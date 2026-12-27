package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MITRETechnique maps an observed behavior to the MITRE ATT&CK framework.
type MITRETechnique struct {
	Tactic        string `json:"tactic"`
	TechniqueID   string `json:"technique_id"`
	TechniqueName string `json:"technique_name"`
	Evidence      string `json:"evidence,omitempty"`
}

// SuggestedRule holds a candidate detection rule or a plain-text suggestion.
type SuggestedRule struct {
	Format string `json:"format"` // "yara", "sigma", or "note"
	Name   string `json:"name"`
	Rule   string `json:"rule"`
}

func (r *SuggestedRule) UnmarshalJSON(data []byte) error {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte{'"'}) {
		var note string
		if err := json.Unmarshal(data, &note); err != nil {
			return err
		}
		*r = SuggestedRule{Format: "note", Rule: note}
		return nil
	}
	type structuredRule SuggestedRule
	return json.Unmarshal(data, (*structuredRule)(r))
}

// AIAnalysisRequest is the structured input sent to an AIProvider.
type AIAnalysisRequest struct {
	Timeline ReplayTimeline         `json:"timeline"`
	Payloads []StaticAnalysisResult `json:"payloads,omitempty"`
	IOCs     IOCSet                 `json:"iocs"`
}

// AIAnalysisResult is the strict-schema structured output expected from an AIProvider.
type AIAnalysisResult struct {
	Narrative           string           `json:"narrative"`
	Intent              string           `json:"intent"`
	SophisticationScore int              `json:"sophistication_score"`
	MITREAttack         []MITRETechnique `json:"mitre_attack"`
	PayloadBehavior     string           `json:"payload_behavior"`
	IOCs                IOCSet           `json:"iocs"`
	SuggestedRules      []SuggestedRule  `json:"suggested_rules,omitempty"`
	Provider            string           `json:"provider,omitempty"`
	Model               string           `json:"model,omitempty"`
	PromptTokens        int              `json:"prompt_tokens,omitempty"`
	CompletionTokens    int              `json:"completion_tokens,omitempty"`
	budgetFallback      bool
}

// Validate enforces the required JSON schema contract on AI analysis outputs.
func (r AIAnalysisResult) Validate() error {
	if strings.TrimSpace(r.Narrative) == "" {
		return errors.New("ai analysis narrative must not be empty")
	}
	if strings.TrimSpace(r.Intent) == "" {
		return errors.New("ai analysis intent must not be empty")
	}
	if r.SophisticationScore < 1 || r.SophisticationScore > 10 {
		return fmt.Errorf("ai analysis sophistication_score must be between 1 and 10, got %d", r.SophisticationScore)
	}
	for i, t := range r.MITREAttack {
		if strings.TrimSpace(t.TechniqueID) == "" || strings.TrimSpace(t.TechniqueName) == "" {
			return fmt.Errorf("mitre_attack[%d] requires technique_id and technique_name", i)
		}
	}
	return nil
}

// AIProvider abstracts the LLM analysis stage so real providers and mocks are interchangeable.
type AIProvider interface {
	AnalyzeAttack(ctx context.Context, req AIAnalysisRequest) (AIAnalysisResult, error)
}

// ModelVersioner is an optional interface implemented by AIProviders that expose their model identifier
// so deduplication caches can invalidate stale analyses when the model changes.
type ModelVersioner interface {
	ModelVersion() string
}

// MockAIProvider is a deterministic offline AIProvider for tests and local pipeline runs.
type MockAIProvider struct {
	Model    string
	Response *AIAnalysisResult
	Err      error
	calls    atomic.Int64
}

// ModelVersion returns the model identifier used by MockAIProvider.
func (m *MockAIProvider) ModelVersion() string {
	if s := strings.TrimSpace(m.Model); s != "" {
		return s
	}
	if m.Response != nil {
		if s := strings.TrimSpace(m.Response.Model); s != "" {
			return s
		}
	}
	return "mock-deterministic-v1"
}

// Calls returns how many times AnalyzeAttack has been invoked.
func (m *MockAIProvider) Calls() int64 {
	return m.calls.Load()
}

// AnalyzeAttack returns the configured response/error or synthesizes a deterministic schema-valid analysis.
func (m *MockAIProvider) AnalyzeAttack(ctx context.Context, req AIAnalysisRequest) (AIAnalysisResult, error) {
	if err := ctx.Err(); err != nil {
		return AIAnalysisResult{}, err
	}
	m.calls.Add(1)
	if m.Err != nil {
		return AIAnalysisResult{}, m.Err
	}
	if m.Response != nil {
		cp := *m.Response
		if err := cp.Validate(); err != nil {
			return AIAnalysisResult{}, err
		}
		return cp, nil
	}

	intent := "reconnaissance"
	score := 3
	var techniques []MITRETechnique

	if len(req.Timeline.Credentials) > 0 {
		techniques = append(techniques, MITRETechnique{
			Tactic:        "Credential Access",
			TechniqueID:   "T1110",
			TechniqueName: "Brute Force",
			Evidence:      fmt.Sprintf("%d credential attempts", len(req.Timeline.Credentials)),
		})
	}
	if len(req.Timeline.Commands) > 0 {
		techniques = append(techniques, MITRETechnique{
			Tactic:        "Execution",
			TechniqueID:   "T1059.004",
			TechniqueName: "Unix Shell",
			Evidence:      req.Timeline.Commands[0],
		})
	}
	if len(req.Timeline.DroppedFiles) > 0 || len(req.IOCs.URLs) > 0 {
		intent = "botnet_recruitment"
		score = 5
		techniques = append(techniques, MITRETechnique{
			Tactic:        "Command and Control",
			TechniqueID:   "T1105",
			TechniqueName: "Ingress Tool Transfer",
			Evidence:      firstNonEmpty(firstSlice(req.IOCs.URLs), "dropped payload"),
		})
	}
	if len(req.IOCs.Persistence) > 0 {
		score += 2
		techniques = append(techniques, MITRETechnique{
			Tactic:        "Persistence",
			TechniqueID:   "T1053.003",
			TechniqueName: "Cron",
			Evidence:      strings.Join(req.IOCs.Persistence, ", "),
		})
	}
	for _, p := range req.Payloads {
		for _, rule := range p.RuleMatches {
			if rule == "cryptominer_stratum" {
				intent = "cryptominer"
				score = 7
			}
		}
		if p.DeobfuscationLayers > 0 {
			score++
			techniques = append(techniques, MITRETechnique{
				Tactic:        "Defense Evasion",
				TechniqueID:   "T1027",
				TechniqueName: "Obfuscated Files or Information",
				Evidence:      fmt.Sprintf("%d obfuscation layers decoded", p.DeobfuscationLayers),
			})
		}
	}
	if score > 10 {
		score = 10
	}

	payloadSummary := "No payloads dropped during session."
	if len(req.Payloads) > 0 {
		var parts []string
		for _, p := range req.Payloads {
			parts = append(parts, fmt.Sprintf("%s (%s, %d bytes, tool=%s)", p.Filename, p.Format, p.SizeBytes, p.DecompilerUsed))
		}
		payloadSummary = "Analyzed payloads: " + strings.Join(parts, "; ")
	}

	narrative := fmt.Sprintf("Session %s from %s executed %d command(s) with %d dropped file(s); classified as %s.",
		firstNonEmpty(req.Timeline.SessionID, "unknown"),
		firstNonEmpty(req.Timeline.SrcIP, "unknown-ip"),
		len(req.Timeline.Commands),
		len(req.Timeline.DroppedFiles),
		intent,
	)

	var rules []SuggestedRule
	if len(req.IOCs.URLs) > 0 {
		rules = append(rules, SuggestedRule{
			Format: "sigma",
			Name:   "honeypot_observed_payload_url",
			Rule:   fmt.Sprintf("detection:\n  selection:\n    CommandLine|contains: '%s'\n  condition: selection", req.IOCs.URLs[0]),
		})
	}

	res := AIAnalysisResult{
		Narrative:           narrative,
		Intent:              intent,
		SophisticationScore: score,
		MITREAttack:         techniques,
		PayloadBehavior:     payloadSummary,
		IOCs:                req.IOCs,
		SuggestedRules:      rules,
		Provider:            "mock",
		Model:               m.ModelVersion(),
	}
	return res, res.Validate()
}

// OpenAICompatibleConfig configures an HTTP OpenAI-compatible chat completions provider.
type OpenAICompatibleConfig struct {
	Endpoint           string
	APIKey             string
	Model              string
	Client             *http.Client
	MaxPromptBytes     int
	MaxDecompiledBytes int
	DailyTokenBudget   int64
	// Ledger persists the daily budget; nil keeps it in memory.
	Ledger TokenLedger
}

// TokenLedger records daily token usage against a limit.
type TokenLedger interface {
	Reserve(ctx context.Context, day time.Time, tokens, limit int64) (bool, error)
	Adjust(ctx context.Context, day time.Time, delta int64) error
}

const (
	maxPromptBytes                  = 16 << 10
	maxDecompiledBytes              = 4 << 10
	maxCompletionTokens             = 1024
	defaultAIDailyTokenBudget int64 = 100_000
	aiInstructions                  = "You are a malware and honeypot analyst. Respond with a single JSON object matching keys: narrative, intent, sophistication_score (1-10), mitre_attack ([{tactic,technique_id,technique_name,evidence}]), payload_behavior, iocs, suggested_rules."
)

// OpenAICompatibleProvider calls an OpenAI-compatible JSON chat completions API.
type OpenAICompatibleProvider struct {
	endpoint        string
	apiKey          string
	model           string
	client          *http.Client
	tokenBudget     int64
	promptLimit     int
	decompiledLimit int
	budgetMu        sync.Mutex
	budgetDay       time.Time
	budgetUsed      int64
	fallback        MockAIProvider
	ledger          TokenLedger
}

// NewOpenAICompatibleProvider creates a validated OpenAICompatibleProvider.
func NewOpenAICompatibleProvider(cfg OpenAICompatibleConfig) (*OpenAICompatibleProvider, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("llm endpoint must not be blank")
	}
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid llm endpoint %q", cfg.Endpoint)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("llm endpoint %q must use https for non-loopback hosts", cfg.Endpoint)
		}
	default:
		return nil, fmt.Errorf("unsupported llm endpoint scheme %q", u.Scheme)
	}
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("llm api key must not be blank")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return nil, errors.New("llm model must not be blank")
	}
	if cfg.DailyTokenBudget < 0 {
		return nil, errors.New("llm daily token budget must not be negative")
	}
	if cfg.DailyTokenBudget == 0 {
		cfg.DailyTokenBudget = defaultAIDailyTokenBudget
	}
	if cfg.MaxPromptBytes == 0 {
		cfg.MaxPromptBytes = maxPromptBytes
	}
	if cfg.MaxPromptBytes < 2048 || cfg.MaxDecompiledBytes < 0 {
		return nil, errors.New("llm prompt limit must be at least 2048 bytes and decompiled excerpt limit must not be negative")
	}
	if cfg.MaxDecompiledBytes == 0 {
		cfg.MaxDecompiledBytes = maxDecompiledBytes
	}
	var client http.Client
	if cfg.Client != nil {
		client = *cfg.Client
	} else {
		client = http.Client{Timeout: 60 * time.Second}
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errors.New("redirects are not allowed for llm provider requests")
	}
	return &OpenAICompatibleProvider{
		endpoint:        strings.TrimRight(cfg.Endpoint, "/"),
		apiKey:          cfg.APIKey,
		model:           cfg.Model,
		client:          &client,
		tokenBudget:     cfg.DailyTokenBudget,
		promptLimit:     cfg.MaxPromptBytes,
		decompiledLimit: cfg.MaxDecompiledBytes,
		ledger:          cfg.Ledger,
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

// ModelVersion returns a cache-safe version key combining the sanitized endpoint and configured model name.
func (p *OpenAICompatibleProvider) ModelVersion() string {
	u, err := url.Parse(p.endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return p.model
	}
	base := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimRight(u.Path, "/")
	return base + "|" + p.model
}

// AnalyzeAttack sends the structured timeline, payloads, and IOCs to the LLM and validates its JSON response.
func (p *OpenAICompatibleProvider) AnalyzeAttack(ctx context.Context, req AIAnalysisRequest) (AIAnalysisResult, error) {
	reqPayload, err := boundedAIInput(req, p.promptLimit-len(aiInstructions), p.decompiledLimit)
	if err != nil {
		return AIAnalysisResult{}, fmt.Errorf("marshal ai request: %w", err)
	}

	content, usage, err := p.completeJSON(ctx, aiInstructions, reqPayload, maxCompletionTokens)
	if errors.Is(err, errLLMBudget) {
		result, err := p.fallback.AnalyzeAttack(ctx, req)
		result.budgetFallback = true
		return result, err
	}
	if err != nil {
		return AIAnalysisResult{}, err
	}
	var result AIAnalysisResult
	if err := json.Unmarshal([]byte(content), &result); err != nil {
		return AIAnalysisResult{}, fmt.Errorf("decode llm analysis json: %w", err)
	}
	result.Provider = "openai-compatible"
	result.Model = p.model
	result.PromptTokens = usage.prompt
	result.CompletionTokens = usage.completion
	if err := result.Validate(); err != nil {
		return AIAnalysisResult{}, fmt.Errorf("invalid llm schema: %w", err)
	}
	return result, nil
}

// ErrTokenBudget reports that the daily token cap would be exceeded.
var ErrTokenBudget = errLLMBudget

var errLLMBudget = errors.New("llm daily token budget exhausted")

// CompleteText sends one plain-text chat completion within the daily token budget.
func (p *OpenAICompatibleProvider) CompleteText(ctx context.Context, instructions string, input []byte, maxTokens int) (string, error) {
	content, _, err := p.complete(ctx, instructions, input, maxTokens, false)
	if err == nil && strings.TrimSpace(content) == "" {
		err = errors.New("llm response was empty")
	}
	return content, err
}

type completionUsage struct {
	prompt, completion int
	requested          bool
}

func (p *OpenAICompatibleProvider) completeJSON(ctx context.Context, instructions string, input []byte, maxTokens int) (string, completionUsage, error) {
	return p.complete(ctx, instructions, input, maxTokens, true)
}

func (p *OpenAICompatibleProvider) complete(ctx context.Context, instructions string, input []byte, maxTokens int, jsonObject bool) (string, completionUsage, error) {
	var usage completionUsage
	body := map[string]any{
		"model":      p.model,
		"max_tokens": maxTokens,
		"messages": []map[string]string{
			{
				"role":    "system",
				"content": instructions,
			},
			{
				"role":    "user",
				"content": string(input),
			},
		},
	}
	if jsonObject {
		body["response_format"] = map[string]string{"type": "json_object"}
	}
	bodyBytes, err := json.Marshal(body)
	if err != nil {
		return "", usage, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint+"/chat/completions", bytes.NewReader(bodyBytes))
	if err != nil {
		return "", usage, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

	reserved := int64(len(instructions) + len(input) + 128 + maxTokens)
	day, ok := time.Now().UTC().Truncate(24*time.Hour), false
	if p.ledger == nil {
		day, ok = p.reserveTokens(time.Now(), reserved)
	} else if ok, err = p.ledger.Reserve(ctx, day, reserved, p.tokenBudget); err != nil {
		return "", usage, err
	}
	if !ok {
		return "", usage, errLLMBudget
	}
	usage.requested = true
	resp, err := p.client.Do(httpReq)
	if err != nil {
		return "", usage, fmt.Errorf("llm request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return "", usage, fmt.Errorf("read llm response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", usage, fmt.Errorf("llm endpoint returned status %d", resp.StatusCode)
	}

	var envelope struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(respBytes, &envelope); err != nil {
		return "", usage, fmt.Errorf("decode llm envelope: %w", err)
	}
	if reported := envelope.Usage; reported != nil && reported.PromptTokens > 0 && reported.CompletionTokens >= 0 {
		usage.prompt, usage.completion = reported.PromptTokens, reported.CompletionTokens
		if p.ledger == nil {
			p.reconcileTokens(day, reserved, int64(usage.prompt), int64(usage.completion))
		} else {
			const most = 1 << 40
			actual := min(int64(usage.prompt), most) + min(int64(usage.completion), most)
			if err := p.ledger.Adjust(context.WithoutCancel(ctx), day, actual-reserved); err != nil {
				return "", usage, fmt.Errorf("record llm usage: %w", err)
			}
		}
	}
	if len(envelope.Choices) == 0 {
		return "", usage, errors.New("llm response contained no choices")
	}
	return envelope.Choices[0].Message.Content, usage, nil
}

func (p *OpenAICompatibleProvider) reserveTokens(now time.Time, tokens int64) (time.Time, bool) {
	day := now.UTC().Truncate(24 * time.Hour)
	p.budgetMu.Lock()
	defer p.budgetMu.Unlock()
	if day.After(p.budgetDay) {
		p.budgetDay, p.budgetUsed = day, 0
	}
	if tokens > p.tokenBudget-p.budgetUsed {
		return p.budgetDay, false
	}
	p.budgetUsed += tokens
	return p.budgetDay, true
}

func (p *OpenAICompatibleProvider) reconcileTokens(day time.Time, reserved, prompt, completion int64) {
	p.budgetMu.Lock()
	defer p.budgetMu.Unlock()
	if day.Equal(p.budgetDay) {
		p.budgetUsed -= reserved
		for _, tokens := range []int64{prompt, completion} {
			p.budgetUsed += min(tokens, math.MaxInt64-p.budgetUsed)
		}
	}
}

func boundedAIInput(req AIAnalysisRequest, limit, decompiledLimit int) ([]byte, error) {
	req = sanitizeAIRequestForExternal(req)
	req.Payloads = append([]StaticAnalysisResult(nil), req.Payloads...)
	for i := range req.Payloads {
		req.Payloads[i].DecompiledCode = trimUTF8(req.Payloads[i].DecompiledCode, decompiledLimit)
	}
	data, err := json.Marshal(req)
	if err != nil || len(data) <= limit {
		return data, err
	}

	req.Timeline.Transcript = ""
	req.Timeline.Events = nil
	req.Timeline.Credentials = nil
	req.Timeline.Commands = append([]string(nil), req.Timeline.Commands...)
	for i := range req.Timeline.Commands {
		req.Timeline.Commands[i] = trimUTF8(req.Timeline.Commands[i], 1024)
	}
	for i := range req.Payloads {
		p := &req.Payloads[i]
		*p = StaticAnalysisResult{
			SHA256: trimUTF8(p.SHA256, 64), Format: p.Format, SizeBytes: p.SizeBytes,
			DecompilerUsed: trimUTF8(p.DecompilerUsed, 64), DecompiledCode: p.DecompiledCode,
			RuleMatches: p.RuleMatches,
		}
	}
	for {
		data, err = json.Marshal(req)
		if err != nil || len(data) <= limit {
			return data, err
		}
		shortenedExcerpt := false
		for i := range req.Payloads {
			p := &req.Payloads[i]
			if p.DecompiledCode != "" {
				p.DecompiledCode = trimUTF8(p.DecompiledCode, len(p.DecompiledCode)/2)
				shortenedExcerpt = true
			}
		}
		if shortenedExcerpt {
			continue
		}
		switch {
		case len(req.Timeline.Commands) > 0 || len(req.Payloads) > 1:
			req.Timeline.Commands = req.Timeline.Commands[:len(req.Timeline.Commands)/2]
			if len(req.Payloads) > 1 {
				req.Payloads = req.Payloads[:len(req.Payloads)/2]
			}
		case len(req.Timeline.DroppedFiles) > 0 || len(req.Timeline.URLs) > 0:
			req.Timeline.DroppedFiles = nil
			req.Timeline.URLs = nil
		case len(req.IOCs.IPs)+len(req.IOCs.Domains)+len(req.IOCs.URLs)+len(req.IOCs.Wallets)+len(req.IOCs.Persistence)+len(req.IOCs.Hashes) > 0:
			req.IOCs = IOCSet{}
		case len(req.Payloads) > 0 && len(req.Payloads[0].RuleMatches) > 0:
			req.Payloads[0].RuleMatches = nil
		default:
			return json.Marshal(AIAnalysisRequest{Timeline: ReplayTimeline{
				SessionID: trimUTF8(req.Timeline.SessionID, 128),
				SensorID:  trimUTF8(req.Timeline.SensorID, 128),
			}})
		}
	}
}

func trimUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}

// AIAnalyzerAdapter adapts AIProvider to the scaffold Analyzer interface.
type AIAnalyzerAdapter struct {
	Provider AIProvider
}

// Analyze unmarshals a ReplayTimeline JSON payload and returns JSON-encoded AIAnalysisResult.
func (a AIAnalyzerAdapter) Analyze(ctx context.Context, replay []byte) ([]byte, error) {
	if a.Provider == nil {
		return nil, errors.New("ai provider must not be nil")
	}
	var tl ReplayTimeline
	if err := json.Unmarshal(replay, &tl); err != nil {
		return nil, fmt.Errorf("unmarshal replay timeline: %w", err)
	}
	iocs := ExtractIOCs(strings.Join(tl.Commands, "\n") + "\n" + tl.Transcript)
	res, err := a.Provider.AnalyzeAttack(ctx, AIAnalysisRequest{
		Timeline: tl,
		IOCs:     iocs,
	})
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

func sanitizeAIRequestForExternal(req AIAnalysisRequest) AIAnalysisRequest {
	sanitized := req
	sanitized.Payloads = append([]StaticAnalysisResult(nil), req.Payloads...)
	for i := range sanitized.Payloads {
		sanitized.Payloads[i].Functions = nil
	}
	if len(req.Timeline.Credentials) > 0 {
		creds := make([]CredentialAttempt, len(req.Timeline.Credentials))
		for i, c := range req.Timeline.Credentials {
			if c.Password != "" {
				c.Password = "[REDACTED]"
			}
			creds[i] = c
		}
		sanitized.Timeline.Credentials = creds
	}
	if len(req.Timeline.Events) > 0 {
		events := make([]TimelineEvent, len(req.Timeline.Events))
		for i, ev := range req.Timeline.Events {
			if len(ev.Metadata) > 0 {
				meta := make(map[string]string, len(ev.Metadata))
				for k, v := range ev.Metadata {
					if strings.EqualFold(k, "password") && v != "" {
						meta[k] = "[REDACTED]"
					} else {
						meta[k] = v
					}
				}
				ev.Metadata = meta
			}
			events[i] = ev
		}
		sanitized.Timeline.Events = events
	}
	return sanitized
}

func firstSlice(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}
