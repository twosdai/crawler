package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/shipper"
	"github.com/twosdai/crawler/internal/storage"
)

type streamJobQueue struct {
	process func(ctx context.Context, job pipeline.AnalysisJob) error
}

func (q streamJobQueue) Enqueue(ctx context.Context, job pipeline.AnalysisJob) error {
	return q.process(ctx, job)
}

func (streamJobQueue) Dequeue(context.Context) (pipeline.AnalysisJob, error) {
	return pipeline.AnalysisJob{}, errors.New("streamJobQueue processes jobs inline on Enqueue")
}

type options struct {
	cowrie, artifacts, ttyDir, out, metricsAddr string
	s3Prefix, keyFile                           string
	s3                                          shipper.S3Options
	jobLease                                    time.Duration
	sandbox, once, mockAI, backfill             bool
	backfillPayload                             string
	aiDailyTokenBudget                          string
	aiModel                                     string
	aiMaxPromptBytes, aiMaxDecompiledBytes      int
}

func main() {
	var opts options
	flag.StringVar(&opts.cowrie, "cowrie", "", "path to Cowrie JSONL log file")
	flag.StringVar(&opts.artifacts, "artifacts", "", "optional directory containing downloaded payload artifacts")
	flag.StringVar(&opts.s3Prefix, "s3-prefix", "crawler", "S3 artifact object key prefix (match shipper -prefix)")
	flag.StringVar(&opts.keyFile, "key-file", "", "path to the shipper's hex encryption key (or set CRAWLER_SHIPPER_KEY_HEX)")
	flag.StringVar(&opts.ttyDir, "tty-dir", "", "optional base directory containing Cowrie ttylog files")
	flag.StringVar(&opts.out, "out", "", "optional file path to write JSON reports in -cowrie mode (defaults to stdout)")
	flag.StringVar(&opts.metricsAddr, "metrics-addr", "", "optional HTTP address for /metrics and /healthz")
	flag.DurationVar(&opts.jobLease, "job-lease", pipeline.DefaultJobLease, "lease duration before a crashed worker's processing job is reclaimed")
	flag.BoolVar(&opts.sandbox, "sandbox", false, "enable air-gapped Docker sandbox for binary decompilation")
	flag.BoolVar(&opts.once, "once", true, "drain the current PostgreSQL queue and exit instead of polling")
	flag.BoolVar(&opts.mockAI, "mock-ai", false, "use the mock AI provider even if a remote provider is configured")
	flag.BoolVar(&opts.backfill, "backfill-functions", false,
		"index the functions of stored binaries that have none, then exit (requires -sandbox and DATABASE_URL)")
	flag.StringVar(&opts.backfillPayload, "function-payload-prefix", "",
		"with -backfill-functions, re-index the native payload matching a unique 12–64 character SHA-256 prefix")
	opts.bindModelFlag(flag.CommandLine)
	flag.StringVar(&opts.aiDailyTokenBudget, "ai-daily-token-budget", os.Getenv("CRAWLER_AI_DAILY_TOKEN_BUDGET"),
		"remote AI token budget per worker per UTC day (0 or unset uses the default)")
	flag.IntVar(&opts.aiMaxPromptBytes, "ai-max-prompt-bytes", 0, "remote AI prompt byte limit (0 uses 16 KiB)")
	flag.IntVar(&opts.aiMaxDecompiledBytes, "ai-max-decompiled-bytes", 0, "remote AI excerpt byte limit per payload (0 uses 4 KiB)")
	opts.s3.BindFlags(flag.CommandLine)
	flag.Parse()

	logOut := os.Stdout
	if opts.cowrie != "" && opts.out == "" {
		logOut = os.Stderr
	}
	logger := observability.NewServiceLogger(logOut, "crawler-worker", observability.ParseLogLevel(os.Getenv("LOG_LEVEL")))
	databaseURL := storage.Credential(os.Getenv, "database-url", "DATABASE_URL")
	if opts.cowrie == "" && databaseURL == "" {
		logger.Error("-cowrie or DATABASE_URL is required")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts, databaseURL, logger, os.Stdout); err != nil && ctx.Err() == nil {
		logger.Error("worker stopped", "error", err)
		os.Exit(1)
	}
}

func (opts *options) bindModelFlag(fs *flag.FlagSet) {
	fs.StringVar(&opts.aiModel, "ai-model", os.Getenv("CRAWLER_LLM_MODEL"), "remote AI model identifier (or set CRAWLER_LLM_MODEL)")
}

func loadLLMAPIKey() (string, error) {
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		key, err := os.ReadFile(filepath.Join(dir, "llm-api-key"))
		switch {
		case err == nil:
			if value := strings.TrimSpace(string(key)); value != "" {
				return value, nil
			}
			return "", errors.New("llm-api-key credential is empty")
		case !errors.Is(err, os.ErrNotExist):
			return "", fmt.Errorf("read llm-api-key credential: %w", err)
		}
	}
	return strings.TrimSpace(os.Getenv("CRAWLER_LLM_API_KEY")), nil
}

func newAIProvider(opts options) (pipeline.AIProvider, error) {
	if endpoint := os.Getenv("CRAWLER_LLM_ENDPOINT"); !opts.mockAI && endpoint != "" {
		var budget int64
		if opts.aiDailyTokenBudget != "" {
			var err error
			budget, err = strconv.ParseInt(opts.aiDailyTokenBudget, 10, 64)
			if err != nil {
				return nil, errors.New("AI daily token budget must be a non-negative integer")
			}
		}
		key, err := loadLLMAPIKey()
		if err != nil {
			return nil, err
		}
		return pipeline.NewOpenAICompatibleProvider(pipeline.OpenAICompatibleConfig{
			Endpoint:           endpoint,
			APIKey:             key,
			Model:              opts.aiModel,
			DailyTokenBudget:   budget,
			MaxPromptBytes:     opts.aiMaxPromptBytes,
			MaxDecompiledBytes: opts.aiMaxDecompiledBytes,
		})
	}
	return &pipeline.MockAIProvider{}, nil
}

func run(ctx context.Context, opts options, databaseURL string, logger *slog.Logger, output io.Writer) error {
	if opts.backfill {
		return runBackfill(ctx, opts, databaseURL, logger)
	}
	if opts.backfillPayload != "" {
		return errors.New("-function-payload-prefix requires -backfill-functions")
	}
	aiProvider, err := newAIProvider(opts)
	if err != nil {
		return fmt.Errorf("init LLM provider: %w", err)
	}
	artifacts, err := newArtifactLoader(opts, nil, 30*time.Second, time.Second)
	if err != nil {
		return fmt.Errorf("init artifact loader: %w", err)
	}

	staticAnalyzer := &pipeline.StaticAnalyzer{}
	if opts.sandbox {
		runner, err := pipeline.NewDockerSandboxRunner(pipeline.DefaultSandboxConfig(), nil)
		if err != nil {
			return fmt.Errorf("init Docker sandbox: %w", err)
		}
		staticAnalyzer.Sandbox = runner
	}

	var (
		dedup  pipeline.DedupStore
		queue  *pipeline.PostgresJobQueue
		writer storage.Writer
	)
	if databaseURL != "" {
		startup, cancel := context.WithTimeout(ctx, 15*time.Second)
		db, err := storage.OpenPostgres(startup, databaseURL)
		cancel()
		if err != nil {
			return err
		}
		defer func() { _ = db.Close() }()
		queue = pipeline.NewPostgresJobQueueWithConfig(db, pipeline.PostgresJobQueueConfig{
			LeaseTimeout: opts.jobLease,
		})
		dedup = pipeline.NewPostgresDedupStore(db)
		writer = storage.NewPostgresStore(db)
	}
	reg := observability.NewRegistry()
	orch, err := pipeline.NewOrchestrator(dedup, staticAnalyzer, aiProvider, logger)
	if err != nil {
		return err
	}
	orch.Metrics = reg
	orch.Artifacts = artifacts
	if opts.ttyDir != "" {
		orch.TTY = pipeline.DirTTYLoader{BaseDir: opts.ttyDir}
	}
	closeMetrics, err := observability.StartMetricsServer(opts.metricsAddr, reg, logger)
	if err != nil {
		return fmt.Errorf("start metrics server: %w", err)
	}
	defer closeMetrics()
	logger.Info("starting worker", "metrics_addr", opts.metricsAddr, "queue_mode", opts.cowrie == "")
	if opts.cowrie == "" {
		return runQueue(ctx, orch, queue, writer, opts.once)
	}
	return runFile(ctx, orch, writer, opts, output)
}

func runFile(ctx context.Context, orch *pipeline.Orchestrator, writer storage.Writer, opts options, output io.Writer) error {
	f, err := os.Open(opts.cowrie)
	if err != nil {
		return fmt.Errorf("open Cowrie log: %w", err)
	}
	defer func() { _ = f.Close() }()
	reports := make([]pipeline.PipelineReport, 0)
	queue := streamJobQueue{
		process: func(ctx context.Context, job pipeline.AnalysisJob) error {
			rep, err := process(ctx, orch, writer, job)
			if err != nil {
				return fmt.Errorf("process job %s: %w", job.JobID, err)
			}
			reports = append(reports, rep)
			return nil
		},
	}

	sz, err := pipeline.NewSessionizer(queue, pipeline.SessionizerConfig{})
	if err != nil {
		return err
	}

	if _, err := sz.IngestJSONL(ctx, f); err != nil {
		return fmt.Errorf("ingest Cowrie JSONL: %w", err)
	}

	outBytes, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal reports: %w", err)
	}

	if opts.out != "" {
		if err := os.WriteFile(opts.out, outBytes, 0o600); err != nil {
			return fmt.Errorf("write output file: %w", err)
		}
	} else if _, err := fmt.Fprintln(output, string(outBytes)); err != nil {
		return fmt.Errorf("write reports: %w", err)
	}
	orch.Logger.Info("pipeline complete", "reports", len(reports), "out", opts.out)
	return nil
}

func process(ctx context.Context, orch *pipeline.Orchestrator, writer storage.Writer, job pipeline.AnalysisJob) (pipeline.PipelineReport, error) {
	return processWithLeaseCheck(ctx, orch, writer, nil, job)
}

func processWithLeaseCheck(ctx context.Context, orch *pipeline.Orchestrator, writer storage.Writer, beforeSave func(context.Context) error, job pipeline.AnalysisJob) (pipeline.PipelineReport, error) {
	report, err := orch.ProcessJob(ctx, job)
	if err != nil || writer == nil {
		return report, err
	}
	record, err := pipeline.ToAttackReport(report, job, "")
	if err != nil {
		return report, err
	}
	if beforeSave != nil {
		if err := beforeSave(ctx); err != nil {
			return report, err
		}
	}
	return report, writer.SaveAttackReport(ctx, record)
}

type workerQueue interface {
	Dequeue(context.Context) (pipeline.AnalysisJob, error)
	TryDequeue(context.Context) (pipeline.AnalysisJob, bool, error)
	PendingDepth(context.Context) (int64, error)
	Finish(context.Context, string, error) error
	Requeue(context.Context, string) error
}

type leaseExtender interface {
	ExtendLease(context.Context, string) error
	LeaseDuration() time.Duration
}

func startLeaseHeartbeat(ctx context.Context, queue workerQueue, jobID string, logger *slog.Logger) (context.Context, func()) {
	extender, ok := queue.(leaseExtender)
	if !ok {
		return ctx, func() {}
	}
	lease := extender.LeaseDuration()
	if lease <= 0 {
		return ctx, func() {}
	}
	interval := lease / 3
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	jobCtx, cancelJob := context.WithCancelCause(ctx)
	hbCtx, cancelHB := context.WithCancel(jobCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-ticker.C:
				extCtx, extCancel := context.WithTimeout(hbCtx, interval)
				err := extender.ExtendLease(extCtx, jobID)
				extCancel()
				if err != nil && hbCtx.Err() == nil {
					if errors.Is(err, pipeline.ErrJobLeaseLost) {
						logger.Warn("job lease lost during processing; aborting job", "job_id", jobID, "error", err)
						cancelJob(err)
						return
					}
					logger.Warn("extend job lease failed", "job_id", jobID, "error", err)
				}
			}
		}
	}()
	return jobCtx, func() {
		cancelHB()
		<-done
		cancelJob(nil)
	}
}

var errLeaseVerifyTransient = errors.New("verify job lease before save")

func runQueue(ctx context.Context, orch *pipeline.Orchestrator, queue workerQueue, writer storage.Writer, once bool) error {
	var failures int
	orch.UpdateQueueDepth(ctx, queue)
	for {
		var job pipeline.AnalysisJob
		var err error
		if once {
			var found bool
			job, found, err = queue.TryDequeue(ctx)
			if err == nil && !found {
				orch.UpdateQueueDepth(ctx, queue)
				if failures > 0 {
					return fmt.Errorf("%d queued jobs failed", failures)
				}
				return nil
			}
		} else {
			job, err = queue.Dequeue(ctx)
		}
		if err != nil {
			return err
		}
		orch.UpdateQueueDepth(ctx, queue)
		jobCtx, stopHeartbeat := startLeaseHeartbeat(ctx, queue, job.JobID, orch.Logger)
		var beforeSave func(context.Context) error
		if extender, ok := queue.(leaseExtender); ok {
			beforeSave = func(saveCtx context.Context) error {
				if err := extender.ExtendLease(saveCtx, job.JobID); err != nil {
					if errors.Is(err, pipeline.ErrJobLeaseLost) {
						return err
					}
					return fmt.Errorf("%w: %w", errLeaseVerifyTransient, err)
				}
				return nil
			}
		}
		_, jobErr := processWithLeaseCheck(jobCtx, orch, writer, beforeSave, job)
		leaseLost := errors.Is(jobErr, pipeline.ErrJobLeaseLost) || errors.Is(context.Cause(jobCtx), pipeline.ErrJobLeaseLost)
		stopHeartbeat()
		if leaseLost {
			orch.Logger.Warn("skipping finish for job whose lease was lost", "job_id", job.JobID)
			continue
		}
		if errors.Is(jobErr, errLeaseVerifyTransient) {
			finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			requeueErr := queue.Requeue(finishCtx, job.JobID)
			cancel()
			if requeueErr != nil && !errors.Is(requeueErr, pipeline.ErrJobLeaseLost) {
				orch.Logger.Warn("requeue job after transient lease verification failure failed; lease expiry will reclaim it", "job_id", job.JobID, "error", requeueErr)
			}
			if once {
				failures++
			}
			orch.Logger.Warn("transient lease check error before save; requeued job", "job_id", job.JobID, "error", jobErr)
			continue
		}
		finishCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		if jobErr != nil && ctx.Err() != nil {
			err = queue.Requeue(finishCtx, job.JobID)
			cancel()
			if err != nil {
				orch.Logger.Error("requeue interrupted job failed", "job_id", job.JobID, "error", err)
				return fmt.Errorf("requeue job %s: %w", job.JobID, errors.Join(jobErr, err))
			}
			return ctx.Err()
		}
		err = queue.Finish(finishCtx, job.JobID, jobErr)
		cancel()
		if err != nil {
			if errors.Is(err, pipeline.ErrJobLeaseLost) {
				orch.Logger.Warn("job lease lost before finish", "job_id", job.JobID, "error", err)
				continue
			}
			return fmt.Errorf("finish job %s: %w", job.JobID, errors.Join(jobErr, err))
		}
		if jobErr != nil {
			if once {
				failures++
			}
			orch.Logger.Error("process job failed", "job_id", job.JobID, "error", jobErr)
			continue
		}
		orch.Logger.Info("job persisted", "job_id", job.JobID, "session_id", job.SessionID)
	}
}
