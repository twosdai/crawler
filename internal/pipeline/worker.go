package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/twosdai/crawler/internal/observability"
)

// ArtifactLoader fetches raw payload bytes by SHA-256 hex digest for static analysis.
type ArtifactLoader interface {
	Load(ctx context.Context, sha256Hex string) (filename string, data []byte, err error)
}

// DirArtifactLoader loads artifacts from a local directory by filename or content SHA-256.
type DirArtifactLoader struct {
	Dir string
}

// Load looks up a file matching sha256Hex in Dir.
func (d DirArtifactLoader) Load(ctx context.Context, sha256Hex string) (string, []byte, error) {
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	if strings.TrimSpace(d.Dir) == "" {
		return "", nil, os.ErrNotExist
	}
	target := strings.ToLower(strings.TrimSpace(sha256Hex))
	if target == "" {
		return "", nil, os.ErrNotExist
	}

	// Fast path: direct filename match (<sha256>), verified against actual content SHA-256.
	direct := filepath.Join(d.Dir, target)
	if data, err := os.ReadFile(direct); err == nil {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) == target {
			return target, data, nil
		}
	}

	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return "", nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		full := filepath.Join(d.Dir, name)
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) == target {
			return name, data, nil
		}
	}
	return "", nil, os.ErrNotExist
}

// TTYLoader loads binary Cowrie ttylog frames for a session.
type TTYLoader interface {
	LoadTTY(ctx context.Context, relPath string) ([]TTYFrame, error)
}

// DirTTYLoader reads Cowrie ttylog files relative to a base directory.
type DirTTYLoader struct {
	BaseDir string
}

// LoadTTY opens and parses a ttylog file beneath BaseDir.
func (d DirTTYLoader) LoadTTY(ctx context.Context, relPath string) ([]TTYFrame, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(d.BaseDir) == "" || strings.TrimSpace(relPath) == "" {
		return nil, os.ErrNotExist
	}
	absBase, err := filepath.Abs(d.BaseDir)
	if err != nil {
		return nil, err
	}
	target := filepath.Join(absBase, filepath.Clean("/"+relPath))
	if !strings.HasPrefix(target, absBase+string(filepath.Separator)) {
		return nil, fmt.Errorf("ttylog path %q escapes base dir", relPath)
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseTTYLog(f)
}

// PipelineReport is the final structured output emitted by the Worker Orchestrator per job.
type PipelineReport struct {
	JobID               string                 `json:"job_id"`
	SessionID           string                 `json:"session_id"`
	SensorID            string                 `json:"sensor_id,omitempty"`
	Trigger             JobTrigger             `json:"trigger"`
	ProcessedAt         time.Time              `json:"processed_at"`
	CommandHashHex      string                 `json:"command_hash_hex"`
	Deduplicated        bool                   `json:"deduplicated"`
	ReusedFromSessionID string                 `json:"reused_from_session_id,omitempty"`
	Timeline            ReplayTimeline         `json:"timeline"`
	Payloads            []StaticAnalysisResult `json:"payloads,omitempty"`
	IOCs                IOCSet                 `json:"iocs"`
	AIAnalysis          *AIAnalysisResult      `json:"ai_analysis,omitempty"`
	Warnings            []string               `json:"warnings,omitempty"`
}

// OrchestratorStats tracks pipeline execution counters.
type OrchestratorStats struct {
	JobsProcessed    atomic.Int64
	DedupHits        atomic.Int64
	PayloadsAnalyzed atomic.Int64
	PayloadCacheHits atomic.Int64
	AIInvocations    atomic.Int64
}

// Orchestrator wires replay, deduplication, isolated static analysis, and AI analysis.
type Orchestrator struct {
	Replayer       CowrieReplayer
	Dedup          DedupStore
	Static         *StaticAnalyzer
	AI             AIProvider
	Artifacts      ArtifactLoader
	TTY            TTYLoader
	Logger         *slog.Logger
	Metrics        *observability.Registry
	ModelVersion   string
	SandboxVersion string
	Stats          OrchestratorStats
	judgeMu        sync.Mutex
	now            func() time.Time
}

func (o *Orchestrator) analysisVersion() AnalysisVersion {
	modelVersion := strings.TrimSpace(o.ModelVersion)
	if modelVersion == "" {
		if mv, ok := o.AI.(ModelVersioner); ok {
			modelVersion = strings.TrimSpace(mv.ModelVersion())
		}
	}
	sandboxVersion := strings.TrimSpace(o.SandboxVersion)
	if sandboxVersion == "" {
		sandboxVersion = o.Static.SandboxVersion()
	}
	return AnalysisVersion{
		ModelVersion:   modelVersion,
		SandboxVersion: sandboxVersion + ";analysis=elf-bounds-v1",
	}
}

// NewOrchestrator creates an Orchestrator with sensible defaults for optional dependencies.
func NewOrchestrator(dedup DedupStore, static *StaticAnalyzer, ai AIProvider, logger *slog.Logger) (*Orchestrator, error) {
	if ai == nil {
		return nil, errors.New("ai provider must not be nil")
	}
	if dedup == nil {
		dedup = NewMemoryDedupStore()
	}
	if static == nil {
		static = &StaticAnalyzer{}
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Orchestrator{
		Replayer: CowrieReplayer{},
		Dedup:    dedup,
		Static:   static,
		AI:       ai,
		Logger:   logger,
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// ProcessJob executes all post-attack pipeline stages for a single AnalysisJob.
func (o *Orchestrator) ProcessJob(ctx context.Context, job AnalysisJob) (PipelineReport, error) {
	var warnings []string

	// 1. Optional TTY log load + deterministic replay timeline construction.
	var ttyFrames []TTYFrame
	if job.TTYLogPath != "" && o.TTY != nil {
		frames, err := o.TTY.LoadTTY(ctx, job.TTYLogPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				warnings = append(warnings, fmt.Sprintf("ttylog load warning (%s): %v", job.TTYLogPath, err))
			}
		} else {
			ttyFrames = frames
		}
	}

	timeline, err := o.Replayer.BuildTimeline(job.Events, ttyFrames)
	if err != nil {
		return PipelineReport{}, fmt.Errorf("build timeline: %w", err)
	}
	if timeline.SessionID == "" {
		timeline.SessionID = job.SessionID
	}
	if timeline.SensorID == "" {
		timeline.SensorID = job.SensorID
	}

	// 2. Compute normalized command-sequence hash and gather payload SHA-256s.
	cmdHash := NormalizedCommandSequenceHash(timeline.Commands)
	cmdHashHex := hex.EncodeToString(cmdHash[:])

	payloadSHAs := collectPayloadSHAs(job.PayloadSHAs, timeline.DroppedFiles)
	dedupKey := SessionDedupKey(timeline.Commands, payloadSHAs)
	version := o.analysisVersion()

	// 3. Static analysis & decompilation per unique payload SHA-256 (deduplicated by SHA-256 and sandbox version).
	var payloadResults []StaticAnalysisResult
	var observeDecompilation func(string, time.Duration, error)
	if o.Metrics != nil {
		observeDecompilation = o.Metrics.ObserveDecompilation
	}
	for _, sha := range payloadSHAs {
		cached, found, err := o.Dedup.LookupPayload(ctx, sha, version.SandboxVersion)
		if err != nil {
			return PipelineReport{}, fmt.Errorf("lookup payload %s: %w", sha, err)
		}
		if o.Metrics != nil {
			o.Metrics.RecordDedupLookup(found)
		}
		if found {
			var res StaticAnalysisResult
			if err := json.Unmarshal(cached.AnalysisJSON, &res); err == nil {
				_ = o.Dedup.LinkPayloadSession(ctx, sha, version.SandboxVersion, timeline.SessionID)
				payloadResults = append(payloadResults, res)
				o.Stats.PayloadCacheHits.Add(1)
				continue
			}
		}

		if o.Artifacts == nil {
			warnings = append(warnings, fmt.Sprintf("no artifact loader configured for payload %s", sha))
			continue
		}
		fname, raw, err := o.Artifacts.Load(ctx, sha)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("artifact %s unavailable: %v", sha, err))
			continue
		}
		res, err := o.Static.analyze(ctx, fname, raw, observeDecompilation)
		if err != nil {
			return PipelineReport{}, fmt.Errorf("static analyze %s: %w", sha, err)
		}
		o.Stats.PayloadsAnalyzed.Add(1)
		payloadResults = append(payloadResults, res)

		if res.Incomplete {
			continue
		}
		rawJSON, err := json.Marshal(res)
		if err == nil {
			_ = o.Dedup.StorePayload(ctx, CachedPayloadAnalysis{
				SHA256:         res.SHA256,
				SandboxVersion: version.SandboxVersion,
				SeenInSessions: []string{timeline.SessionID},
				AnalysisJSON:   rawJSON,
			})
		}
	}

	// 4. Aggregate IOCs across timeline and payload analyses.
	iocSets := []IOCSet{
		ExtractIOCs(strings.Join(timeline.Commands, "\n") + "\n" + timeline.Transcript + "\n" + strings.Join(timeline.URLs, "\n")),
	}
	for _, p := range payloadResults {
		iocSets = append(iocSets, p.IOCs)
	}
	mergedIOCs := MergeIOCs(iocSets...)

	// 5. Deduplicate repeat botnet waves by normalized command-sequence hash.
	report := PipelineReport{
		JobID:          job.JobID,
		SessionID:      timeline.SessionID,
		SensorID:       timeline.SensorID,
		Trigger:        job.Trigger,
		ProcessedAt:    o.now(),
		CommandHashHex: cmdHashHex,
		Timeline:       timeline,
		Payloads:       payloadResults,
		IOCs:           mergedIOCs,
		Warnings:       warnings,
	}

	useConfiguredAI, err := o.shouldAnalyzeRemotely(ctx, timeline, payloadSHAs, version)
	if err != nil {
		return PipelineReport{}, err
	}
	cacheSession := useConfiguredAI && len(timeline.Commands) > 0 &&
		(len(timeline.DroppedFiles) == 0 || len(payloadSHAs) > 0)
	if cacheSession {
		cachedSess, found, err := o.Dedup.LookupSession(ctx, dedupKey, version)
		if err != nil {
			return PipelineReport{}, fmt.Errorf("lookup session dedup: %w", err)
		}
		if o.Metrics != nil {
			o.Metrics.RecordDedupLookup(found)
		}
		if found {
			var priorAI AIAnalysisResult
			if err := json.Unmarshal(cachedSess.AnalysisJSON, &priorAI); err == nil {
				_ = o.Dedup.LinkSession(ctx, dedupKey, version, timeline.SessionID)
				report.Deduplicated = true
				report.ReusedFromSessionID = cachedSess.CanonicalSessionID
				report.AIAnalysis = &priorAI
				o.Stats.DedupHits.Add(1)
				o.Stats.JobsProcessed.Add(1)
				o.Logger.Info("session deduplicated",
					"session_id", timeline.SessionID,
					"reused_from", cachedSess.CanonicalSessionID,
					"command_hash", cmdHashHex,
				)
				return report, nil
			}
		}
	}

	// 6. Run AI analysis stage and cache result for future dedup hits.
	ai := o.AI
	if !useConfiguredAI {
		ai = &MockAIProvider{}
	}
	started := time.Now()
	aiRes, err := ai.AnalyzeAttack(ctx, AIAnalysisRequest{
		Timeline: timeline,
		Payloads: payloadResults,
		IOCs:     mergedIOCs,
	})
	if o.Metrics != nil && useConfiguredAI && !aiRes.budgetFallback {
		provider := aiRes.Provider
		if provider == "" {
			provider = "unknown"
		}
		o.Metrics.ObserveLLMRequest(provider, uint64(max(aiRes.PromptTokens, 0)), uint64(max(aiRes.CompletionTokens, 0)), time.Since(started))
	}
	if err != nil {
		return PipelineReport{}, fmt.Errorf("ai analysis: %w", err)
	}
	if err := aiRes.Validate(); err != nil {
		return PipelineReport{}, fmt.Errorf("validate ai analysis: %w", err)
	}
	o.Stats.AIInvocations.Add(1)
	report.AIAnalysis = &aiRes

	incomplete := slices.ContainsFunc(payloadResults, func(p StaticAnalysisResult) bool { return p.Incomplete })
	if cacheSession && !incomplete && !aiRes.budgetFallback {
		if aiJSON, err := json.Marshal(aiRes); err == nil {
			_ = o.Dedup.StoreSession(ctx, dedupKey, CachedSessionAnalysis{
				CommandHashHex:     cmdHashHex,
				CanonicalSessionID: timeline.SessionID,
				LinkedSessions:     []string{timeline.SessionID},
				PayloadSHAs:        payloadSHAs,
				ModelVersion:       version.ModelVersion,
				SandboxVersion:     version.SandboxVersion,
				AnalysisJSON:       aiJSON,
			})
		}
	}

	o.Stats.JobsProcessed.Add(1)
	o.Logger.Info("session analyzed",
		"session_id", timeline.SessionID,
		"intent", aiRes.Intent,
		"sophistication", aiRes.SophisticationScore,
		"payloads", len(payloadResults),
	)
	return report, nil
}

func (o *Orchestrator) UpdateQueueDepth(ctx context.Context, queue interface {
	PendingDepth(context.Context) (int64, error)
}) {
	if o.Metrics == nil {
		return
	}
	depth, err := queue.PendingDepth(ctx)
	if err != nil {
		o.Logger.Warn("read analysis queue depth", "error", err)
		return
	}
	o.Metrics.SetQueueDepth(depth)
}

// RunQueue consumes jobs from queue until ctx is cancelled, passing each report to sink.
func (o *Orchestrator) RunQueue(ctx context.Context, queue JobQueue, sink func(PipelineReport) error) error {
	for {
		job, err := queue.Dequeue(ctx)
		if err != nil {
			return err
		}
		report, err := o.ProcessJob(ctx, job)
		if err != nil {
			o.Logger.Error("process job failed", "job_id", job.JobID, "error", err)
			continue
		}
		if sink != nil {
			if err := sink(report); err != nil {
				return err
			}
		}
	}
}

func collectPayloadSHAs(jobSHAs []string, dropped []DroppedFile) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			return
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range jobSHAs {
		add(s)
	}
	for _, f := range dropped {
		add(f.SHA256)
	}
	return out
}
