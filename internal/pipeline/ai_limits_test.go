package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestOpenAICompatibleProviderPromptLimits(t *testing.T) {
	const promptLimit, excerptLimit = 3072, 1024
	code := strings.Repeat("界", 5000)
	req := AIAnalysisRequest{
		Timeline: ReplayTimeline{SessionID: "limited", Transcript: strings.Repeat("x", maxPromptBytes)},
		Payloads: []StaticAnalysisResult{{DecompiledCode: code}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
			Messages  []struct{ Content string }
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if len(body.Messages) != 2 {
			t.Errorf("messages = %d, want 2", len(body.Messages))
			return
		}
		if body.MaxTokens != maxCompletionTokens || len(body.Messages[0].Content)+len(body.Messages[1].Content) > promptLimit {
			t.Error("remote request exceeded prompt or completion cap")
		}
		var input AIAnalysisRequest
		if err := json.Unmarshal([]byte(body.Messages[1].Content), &input); err != nil {
			t.Error(err)
			return
		}
		if input.Timeline.SessionID != req.Timeline.SessionID || input.Timeline.Transcript != "" || len(input.Payloads) != 1 {
			t.Error("expected trimmed timeline and retained payload")
		} else if c := input.Payloads[0].DecompiledCode; len(c) <= excerptLimit-utf8.UTFMax || len(c) > excerptLimit || !strings.HasPrefix(code, c) {
			t.Error("expected a UTF-8-safe decompiled excerpt")
		}
		writeBudgetTestResponse(w, t, map[string]int{"prompt_tokens": 120, "completion_tokens": 45})
	}))
	defer srv.Close()
	p, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
		Endpoint: srv.URL, Model: "test", APIKey: "test", MaxPromptBytes: promptLimit, MaxDecompiledBytes: excerptLimit,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.AnalyzeAttack(context.Background(), req)
	if err != nil || result.Provider != "openai-compatible" || req.Payloads[0].DecompiledCode != code {
		t.Fatalf("remote analysis or input preservation failed: %v", err)
	}
}

func TestOpenAICompatibleProviderBudget(t *testing.T) {
	for _, tc := range []struct {
		name       string
		usage      map[string]int
		wantRemote int
	}{
		{"reported usage", map[string]int{"prompt_tokens": 550, "completion_tokens": 100}, 2},
		{"missing usage", nil, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeBudgetTestResponse(w, t, tc.usage)
			}))
			defer srv.Close()
			cfg := OpenAICompatibleConfig{Endpoint: srv.URL, Model: "test", APIKey: "test", DailyTokenBudget: 2200}
			p, err := NewOpenAICompatibleProvider(cfg)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			for range 3 {
				res, err := p.AnalyzeAttack(context.Background(), AIAnalysisRequest{})
				if err != nil {
					t.Fatal(err)
				}
				if res.Provider == "openai-compatible" {
					calls++
				} else if res.Provider != "mock" || !res.budgetFallback {
					t.Fatalf("expected budget fallback, got provider %q", res.Provider)
				}
			}
			if calls != tc.wantRemote {
				t.Fatalf("remote calls = %d, want %d", calls, tc.wantRemote)
			}
			if _, ok := p.reserveTokens(time.Now().UTC().AddDate(0, 0, 1), cfg.DailyTokenBudget); !ok {
				t.Fatal("budget did not reset at UTC day boundary")
			}
			cfg.DailyTokenBudget = -1
			if _, err := NewOpenAICompatibleProvider(cfg); err == nil {
				t.Fatal("negative budget accepted")
			}
		})
	}
}

func writeBudgetTestResponse(w http.ResponseWriter, t *testing.T, usage map[string]int) {
	t.Helper()
	response := map[string]any{
		"choices": []any{map[string]any{"message": map[string]string{
			"content": `{"narrative":"test","intent":"reconnaissance","sophistication_score":3,"payload_behavior":"none","iocs":{}}`,
		}}},
	}
	if usage != nil {
		response["usage"] = usage
	}
	if err := json.NewEncoder(w).Encode(response); err != nil {
		t.Error(err)
	}
}
