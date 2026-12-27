package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/twosdai/crawler/internal/observability"
)

func TestCheckOnlyCommands(t *testing.T) {
	for _, tc := range []struct {
		line string
		want bool
	}{
		{"", false},
		{"whoami; uname -a && pwd || ls -al | echo done;", true},
		{"cat /etc/os-release\ncat /proc/cpuinfo", true},
		{"nproc; date; hostname; printenv; lscpu", true},
		{"id; ./script", false},
		{"echo hello > /tmp/output", false},
		{"echo $(custom)", false},
		{"date -s now", false},
		{"env custom", false},
		{"ls & id", false},
	} {
		if got := checkOnlyCommands([]string{tc.line}); got != tc.want {
			t.Errorf("checkOnlyCommands(%q) = %v, want %v", tc.line, got, tc.want)
		}
	}
	if checkOnlyCommands(nil) {
		t.Fatal("empty command sequence classified as checks")
	}
}

func TestSessionJudgeRoutingAndDedup(t *testing.T) {
	for _, tc := range []struct {
		name, command, verdict string
		file                   bool
		budget                 int64
		wantJudge, wantFull    int64
	}{
		{name: "checks", command: "id && uname -a"},
		{name: "negative verdict", command: "printf done", verdict: `{"interesting":false,"reason":"routine"}`, wantJudge: 1},
		{name: "positive verdict", command: "touch marker", verdict: `{"interesting":true,"reason":"writes file"}`, wantJudge: 1, wantFull: 1},
		{name: "malformed verdict not cached", command: "touch marker", verdict: `{"reason":"missing decision"}`, wantJudge: 2},
		{name: "budget exhausted", command: "touch marker", budget: 1},
		{name: "file bypasses judge", command: "touch marker", file: true, wantFull: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var judgeCalls, fullCalls atomic.Int64
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request struct {
					MaxTokens int `json:"max_tokens"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				content := `{"narrative":"remote report","intent":"test","sophistication_score":1}`
				if request.MaxTokens == 128 {
					judgeCalls.Add(1)
					content = tc.verdict
				} else {
					fullCalls.Add(1)
				}
				err := json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{"message": map[string]string{"content": content}}},
					"usage":   map[string]int{"prompt_tokens": 7, "completion_tokens": 3},
				})
				if err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			provider, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
				Endpoint: server.URL, APIKey: "test", Model: "test", DailyTokenBudget: tc.budget,
			})
			if err != nil {
				t.Fatal(err)
			}
			store := NewMemoryDedupStore()
			metrics := observability.NewRegistry()
			for _, id := range []string{"first", "second"} {
				// A fresh orchestrator verifies verdicts are stored in the shared dedup store.
				orch, err := NewOrchestrator(store, nil, provider, nil)
				if err != nil {
					t.Fatal(err)
				}
				orch.Metrics = metrics
				command := tc.command
				if id == "second" {
					command = strings.ReplaceAll(command, " ", "  ")
				}
				job := AnalysisJob{SessionID: id, Events: []CowrieEvent{
					{EventID: EventLoginSuccess}, {EventID: EventCommandInput, Input: command},
				}}
				if tc.file {
					job.Events = append(job.Events, CowrieEvent{EventID: EventSessionFileDownload})
				}
				report, err := orch.ProcessJob(context.Background(), job)
				if err != nil {
					t.Fatal(err)
				}
				want := "mock"
				if tc.wantFull != 0 {
					want = "openai-compatible"
				}
				if report.AIAnalysis == nil || report.AIAnalysis.Provider != want {
					t.Fatalf("analysis = %+v, want provider %s", report.AIAnalysis, want)
				}
			}
			if judgeCalls.Load() != tc.wantJudge || fullCalls.Load() != tc.wantFull {
				t.Fatalf("requests: judge=%d full=%d; want %d/%d", judgeCalls.Load(), fullCalls.Load(), tc.wantJudge, tc.wantFull)
			}
			if tc.wantJudge == 1 {
				recorder := httptest.NewRecorder()
				metrics.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/metrics", nil))
				for _, want := range []string{
					`crawler_llm_tokens_total{provider="openai-compatible-judge",direction="input"} 7`,
					`crawler_llm_tokens_total{provider="openai-compatible-judge",direction="output"} 3`,
				} {
					if !strings.Contains(recorder.Body.String(), want) {
						t.Errorf("missing metric %s", want)
					}
				}
			}
		})
	}
}
