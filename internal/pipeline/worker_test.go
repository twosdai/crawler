package pipeline

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/observability"
)

func TestOrchestratorGatesConfiguredAI(t *testing.T) {
	for _, tc := range []struct {
		name       string
		activity   CowrieEvent
		payloadSHA string
		wantCalls  int64
	}{
		{name: "connect only"},
		{name: "failed login", activity: CowrieEvent{EventID: EventLoginFailed}},
		{name: "blank command", activity: CowrieEvent{EventID: EventCommandInput, Input: " "}},
		{name: "successful login without activity", activity: CowrieEvent{EventID: EventLoginSuccess}},
		{name: "command without successful login", activity: CowrieEvent{EventID: EventCommandInput, Input: "id"}},
		{name: "download without hash", activity: CowrieEvent{EventID: EventSessionFileDownload}, wantCalls: 1},
		{name: "upload without hash", activity: CowrieEvent{EventID: EventSessionFileUpload}, wantCalls: 1},
		{name: "linked payload without local bytes", payloadSHA: strings.Repeat("a", 64), wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured := &MockAIProvider{Response: &AIAnalysisResult{
				Provider: "openai-compatible", Narrative: "Remote analysis",
				Intent: "test", SophisticationScore: 1,
			}}
			orch, err := NewOrchestrator(nil, nil, configured, nil)
			if err != nil {
				t.Fatal(err)
			}
			job := AnalysisJob{SessionID: "test-session", Events: []CowrieEvent{{
				EventID: EventSessionConnect, Timestamp: time.Now().UTC(), SrcIP: "192.0.2.1", DstPort: 22, Protocol: "ssh",
			}}}
			if tc.activity.EventID != "" {
				job.Events = append(job.Events, tc.activity)
			}
			if tc.payloadSHA != "" {
				job.PayloadSHAs = []string{tc.payloadSHA}
			}
			report, err := orch.ProcessJob(context.Background(), job)
			if err != nil {
				t.Fatal(err)
			}
			if got := configured.Calls(); got != tc.wantCalls {
				t.Fatalf("configured provider calls = %d, want %d", got, tc.wantCalls)
			}
			if report.AIAnalysis == nil {
				t.Fatal("missing analysis")
			}
			wantProvider := "openai-compatible"
			if tc.wantCalls == 0 {
				wantProvider = "mock"
				if report.AIAnalysis.PromptTokens != 0 || report.AIAnalysis.CompletionTokens != 0 {
					t.Fatal("local analysis reported nonzero token usage")
				}
			}
			if report.AIAnalysis.Provider != wantProvider {
				t.Errorf("provider = %q, want %q", report.AIAnalysis.Provider, wantProvider)
			}
			record, err := ToAttackReport(report, job, "")
			if err != nil {
				t.Fatal(err)
			}
			if record.Analysis == nil || record.Analysis.Narrative != report.AIAnalysis.Narrative {
				t.Fatal("analysis narrative not carried into the storage report")
			}
		})
	}
}

func TestOrchestratorEndToEndWithFixturesAndDedup(t *testing.T) {
	ctx := context.Background()
	f, err := os.Open(filepath.Join("testdata", "cowrie_session.jsonl"))
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer func() { _ = f.Close() }()

	queue := NewMemoryJobQueue(8)
	sz, err := NewSessionizer(queue, SessionizerConfig{})
	if err != nil {
		t.Fatalf("NewSessionizer: %v", err)
	}
	jobs, err := sz.IngestJSONL(ctx, f)
	if err != nil {
		t.Fatalf("IngestJSONL: %v", err)
	}
	if len(jobs) != 2 {
		t.Fatalf("expected 2 session jobs, got %d", len(jobs))
	}

	mockAI := &MockAIProvider{}
	dedup := NewMemoryDedupStore()
	orch, err := NewOrchestrator(dedup, &StaticAnalyzer{}, mockAI, nil)
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	orch.Artifacts = DirArtifactLoader{Dir: filepath.Join("testdata", "artifacts")}
	orch.Metrics = observability.NewRegistry()

	// First session: full replay, static deobfuscation, and AI analysis.
	r1, err := orch.ProcessJob(ctx, jobs[0])
	if err != nil {
		t.Fatalf("ProcessJob(0): %v", err)
	}
	if r1.Deduplicated {
		t.Error("first session should not be deduplicated")
	}
	if r1.AIAnalysis == nil || r1.AIAnalysis.Intent != "cryptominer" {
		t.Fatalf("expected cryptominer intent from deobfuscated dropper, got %+v", r1.AIAnalysis)
	}
	if len(r1.Payloads) != 1 || r1.Payloads[0].DeobfuscationLayers < 1 {
		t.Fatalf("expected 1 deobfuscated payload, got %+v", r1.Payloads)
	}
	if !strings.Contains(r1.Payloads[0].DecompiledCode, "stratum+tcp://pool.example.invalid:3333") {
		t.Errorf("expected deobfuscated stratum pool URL, got %q", r1.Payloads[0].DecompiledCode)
	}

	// Second session: repeat botnet wave with whitespace differences -> deduplicated!
	r2, err := orch.ProcessJob(ctx, jobs[1])
	if err != nil {
		t.Fatalf("ProcessJob(1): %v", err)
	}
	if !r2.Deduplicated || r2.ReusedFromSessionID != "sess-wave-01" {
		t.Fatalf("expected second session to reuse sess-wave-01, got dedup=%v reused=%q", r2.Deduplicated, r2.ReusedFromSessionID)
	}
	if mockAI.Calls() != 1 {
		t.Errorf("expected exactly 1 AI invocation across 2 duplicate sessions, got %d", mockAI.Calls())
	}
	if orch.Stats.PayloadCacheHits.Load() != 1 {
		t.Errorf("expected 1 payload cache hit, got %d", orch.Stats.PayloadCacheHits.Load())
	}
	metrics := httptest.NewRecorder()
	orch.Metrics.ServeHTTP(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range []string{
		`crawler_dedup_lookups_total{result="hit"} 2`,
		`crawler_dedup_lookups_total{result="miss"} 2`,
		"crawler_decompilation_duration_seconds_count 1",
		"crawler_llm_request_duration_seconds_count 1",
	} {
		if !strings.Contains(metrics.Body.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}

	// Third session: same commands but a different payload SHA-256 -> must NOT reuse stale AI verdict.
	changedJob := jobs[1]
	changedJob.JobID = "job-changed-payload"
	changedJob.SessionID = "sess-wave-03"
	changedJob.PayloadSHAs = []string{"0000000000000000000000000000000000000000000000000000000000000001"}
	r3, err := orch.ProcessJob(ctx, changedJob)
	if err != nil {
		t.Fatalf("ProcessJob(changed): %v", err)
	}
	if r3.Deduplicated {
		t.Error("session with changed payload SHA-256 must not reuse stale AI verdict")
	}
	if mockAI.Calls() != 2 {
		t.Errorf("expected 2 AI invocations after changed payload, got %d", mockAI.Calls())
	}

	// Fourth session: same commands & payload, upgraded AI model -> payload cache hits, session AI misses.
	mockAI.Model = "mock-deterministic-v2"
	r4, err := orch.ProcessJob(ctx, jobs[1])
	if err != nil {
		t.Fatalf("ProcessJob(model upgrade): %v", err)
	}
	if r4.Deduplicated {
		t.Error("session must not reuse cached AI analysis after model version change")
	}
	if r4.AIAnalysis == nil || r4.AIAnalysis.Model != "mock-deterministic-v2" {
		t.Fatalf("expected upgraded model response, got %+v", r4.AIAnalysis)
	}
	if mockAI.Calls() != 3 {
		t.Errorf("expected 3 AI invocations after model upgrade, got %d", mockAI.Calls())
	}
	if orch.Stats.PayloadCacheHits.Load() != 3 {
		t.Errorf("expected payload cache hit across model-only upgrade, got %d", orch.Stats.PayloadCacheHits.Load())
	}

	// Fifth session: upgraded sandbox version -> both payload and session caches miss.
	orch.Static.Version = "ghidra-11.2"
	r5, err := orch.ProcessJob(ctx, jobs[1])
	if err != nil {
		t.Fatalf("ProcessJob(sandbox upgrade): %v", err)
	}
	if r5.Deduplicated {
		t.Error("session must not reuse cached AI analysis after sandbox version change")
	}
	if mockAI.Calls() != 4 {
		t.Errorf("expected 4 AI invocations after sandbox upgrade, got %d", mockAI.Calls())
	}
	if orch.Stats.PayloadsAnalyzed.Load() != 2 {
		t.Errorf("expected payload to be re-analyzed after sandbox upgrade, got %d", orch.Stats.PayloadsAnalyzed.Load())
	}

	// Sixth session: repeat under the new model + sandbox versions -> both caches hit again.
	r6, err := orch.ProcessJob(ctx, jobs[1])
	if err != nil {
		t.Fatalf("ProcessJob(repeat upgraded): %v", err)
	}
	if !r6.Deduplicated {
		t.Error("repeat session under matching model+sandbox version should deduplicate")
	}
	if mockAI.Calls() != 4 {
		t.Errorf("expected 4 AI invocations after repeat under upgraded version, got %d", mockAI.Calls())
	}
	if orch.Stats.PayloadCacheHits.Load() != 4 {
		t.Errorf("expected 4 payload cache hits, got %d", orch.Stats.PayloadCacheHits.Load())
	}
}

func TestOpenAICompatibleProvider(t *testing.T) {
	if _, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
		Endpoint: "http://api.example.invalid/v1",
		APIKey:   "test-key",
		Model:    "gpt-test",
	}); err == nil {
		t.Fatal("expected non-loopback http llm endpoint to be rejected")
	}

	var receivedBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("unexpected path %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("missing bearer auth header")
		}
		var bodyMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&bodyMap)
		if b, err := json.Marshal(bodyMap); err == nil {
			receivedBody = string(b)
		}
		resp := map[string]any{
			"choices": []map[string]any{
				{
					"message": map[string]string{
						"content": `{"narrative":"SSH brute force followed by shell recon.","intent":"reconnaissance","sophistication_score":3,"mitre_attack":[{"tactic":"Execution","technique_id":"T1059.004","technique_name":"Unix Shell"}],"payload_behavior":"none","iocs":{}}`,
					},
				},
			},
			"usage": map[string]int{
				"prompt_tokens":     120,
				"completion_tokens": 45,
			},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	provider, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
		Endpoint: srv.URL,
		APIKey:   "test-key",
		Model:    "gpt-test",
		Client:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatibleProvider: %v", err)
	}
	otherEndpoint, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
		Endpoint: "https://other.example.invalid/v1?token=secret",
		APIKey:   "test-key",
		Model:    "gpt-test",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatibleProvider other: %v", err)
	}
	if provider.ModelVersion() == otherEndpoint.ModelVersion() {
		t.Fatalf("expected different ModelVersion across endpoints, both got %q", provider.ModelVersion())
	}
	if strings.Contains(otherEndpoint.ModelVersion(), "secret") {
		t.Fatalf("ModelVersion must not include URL query secrets: %q", otherEndpoint.ModelVersion())
	}

	res, err := provider.AnalyzeAttack(context.Background(), AIAnalysisRequest{
		Timeline: ReplayTimeline{
			SessionID: "sess-http",
			Commands:  []string{"id"},
			Credentials: []CredentialAttempt{
				{Username: "root", Password: "super-secret-password", Success: true},
			},
			Events: []TimelineEvent{
				{Sequence: 1, Kind: "login_success", Metadata: map[string]string{"username": "root", "password": "super-secret-password"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("AnalyzeAttack: %v", err)
	}
	if strings.Contains(receivedBody, "super-secret-password") {
		t.Errorf("external LLM request leaked captured password: %s", receivedBody)
	}
	if res.Intent != "reconnaissance" || res.PromptTokens != 120 || res.CompletionTokens != 45 {
		t.Errorf("unexpected AI result: %+v", res)
	}
}

func TestScaffoldInterfacesCompatibility(t *testing.T) {
	ctx := context.Background()
	var replayer Replayer = CowrieReplayer{}
	var dedup Deduplicator = NewMemoryDedupStore()
	var analyzer Analyzer = AIAnalyzerAdapter{Provider: &MockAIProvider{}}

	replayBytes, err := replayer.Replay(ctx, []string{"uname -a", "id"})
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}
	isDup, err := dedup.IsDuplicate(ctx, CommandSequenceHash([]string{"uname -a", "id"}))
	if err != nil || isDup {
		t.Fatalf("IsDuplicate = (%v, %v), want (false, nil)", isDup, err)
	}
	analysisBytes, err := analyzer.Analyze(ctx, replayBytes)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var out AIAnalysisResult
	if err := json.Unmarshal(analysisBytes, &out); err != nil {
		t.Fatalf("unmarshal analysis: %v", err)
	}
	if err := out.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestDirArtifactLoaderVerifiesDigest(t *testing.T) {
	dir := t.TempDir()
	fakeDigest := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := os.WriteFile(filepath.Join(dir, fakeDigest), []byte("wrong-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	loader := DirArtifactLoader{Dir: dir}
	if _, _, err := loader.Load(context.Background(), fakeDigest); !os.IsNotExist(err) {
		t.Fatalf("expected os.ErrNotExist for mismatched digest file, got %v", err)
	}
}

func TestOpenAICompatibleProviderRejectsRedirects(t *testing.T) {
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com/v1/chat/completions", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()
	provider, err := NewOpenAICompatibleProvider(OpenAICompatibleConfig{
		Endpoint: redirSrv.URL,
		APIKey:   "test-key",
		Model:    "gpt-test",
		Client:   redirSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatibleProvider: %v", err)
	}
	if _, err := provider.AnalyzeAttack(context.Background(), AIAnalysisRequest{}); err == nil {
		t.Fatal("expected error when LLM endpoint redirects")
	}
}
