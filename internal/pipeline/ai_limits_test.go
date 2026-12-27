package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestAIAnalysisIOCUnmarshalJSON(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name    string
		input   string
		want    IOCSet
		wantErr bool
	}{
		{
			name:  "object",
			input: `{"ips":["203.0.113.2"],"domains":["example.invalid"],"urls":["https://example.invalid/a"],"hashes":["` + hash + `"]}`,
			want: IOCSet{
				IPs: []string{"203.0.113.2"}, Domains: []string{"example.invalid"},
				URLs: []string{"https://example.invalid/a"}, Hashes: []string{hash},
			},
		},
		{name: "empty array", input: `[]`},
		{
			name:  "strings",
			input: `["2001:db8::1","203.0.113.2","https://example.invalid/a","example.org","` + hash + `","no indicators","203.0.113.2"]`,
			want: IOCSet{
				IPs: []string{"2001:db8::1", "203.0.113.2"}, Domains: []string{"example.invalid", "example.org"},
				URLs: []string{"https://example.invalid/a"}, Hashes: []string{hash},
			},
		},
		{
			name:  "typed entries",
			input: `[{"type":"DOMAIN","value":" example.invalid "},{"type":"persistence","value":"crontab"},{"type":"unknown","value":"ignored"},42,null,"203.0.113.2"]`,
			want:  IOCSet{IPs: []string{"203.0.113.2"}, Domains: []string{"example.invalid"}, Persistence: []string{"crontab"}},
		},
		{name: "invalid primitive", input: `42`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result AIAnalysisResult
			err := json.Unmarshal([]byte(`{"iocs":`+tc.input+`}`), &result)
			if (err != nil) != tc.wantErr {
				t.Fatalf("json.Unmarshal error = %v, want error: %t", err, tc.wantErr)
			}
			if err == nil && !reflect.DeepEqual(result.IOCs, tc.want) {
				t.Errorf("IOCs = %+v, want %+v", result.IOCs, tc.want)
			}
		})
	}
}

func TestSuggestedRuleUnmarshalJSON(t *testing.T) {
	for _, tc := range []struct {
		name    string
		input   string
		want    []SuggestedRule
		wantErr bool
	}{
		{
			name:  "object and string",
			input: `{"suggested_rules":[{"format":"sigma","name":"test","rule":"structured rule"}, "plain-text suggestion"]}`,
			want: []SuggestedRule{
				{Format: "sigma", Name: "test", Rule: "structured rule"},
				{Format: "note", Rule: "plain-text suggestion"},
			},
		},
		{name: "empty list", input: `{"suggested_rules":[]}`},
		{name: "empty string", input: `{"suggested_rules":[""]}`, want: []SuggestedRule{{Format: "note"}}},
		{name: "invalid entry", input: `{"suggested_rules":[42]}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var result AIAnalysisResult
			err := json.Unmarshal([]byte(tc.input), &result)
			if (err != nil) != tc.wantErr {
				t.Fatalf("json.Unmarshal error = %v, want error: %t", err, tc.wantErr)
			}
			if err == nil && !slices.Equal(result.SuggestedRules, tc.want) {
				t.Errorf("suggested rules = %+v, want %+v", result.SuggestedRules, tc.want)
			}
		})
	}
}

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

func TestBoundedAIInputTrimsExcerptsBeforeCommandsAndRules(t *testing.T) {
	const limit = 2048
	code := strings.Repeat("界", limit)
	req := AIAnalysisRequest{
		Timeline: ReplayTimeline{Commands: []string{"id"}},
		Payloads: []StaticAnalysisResult{
			{DecompiledCode: code, RuleMatches: []string{"first_rule"}},
			{DecompiledCode: code, RuleMatches: []string{"second_rule"}},
		},
	}
	data, err := boundedAIInput(req, limit, maxDecompiledBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > limit {
		t.Fatalf("prompt = %d bytes, want at most %d", len(data), limit)
	}
	var input AIAnalysisRequest
	if err := json.Unmarshal(data, &input); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(input.Timeline.Commands, req.Timeline.Commands) || len(input.Payloads) != len(req.Payloads) {
		t.Fatal("expected the command and both payloads to survive trimming")
	}
	for i, p := range input.Payloads {
		if !slices.Equal(p.RuleMatches, req.Payloads[i].RuleMatches) {
			t.Errorf("payload %d lost rule matches: %v", i, p.RuleMatches)
		}
		if p.DecompiledCode == "" || len(p.DecompiledCode) >= maxDecompiledBytes || !strings.HasPrefix(code, p.DecompiledCode) {
			t.Errorf("payload %d did not retain a shortened excerpt", i)
		}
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
