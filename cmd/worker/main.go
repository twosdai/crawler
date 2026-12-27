package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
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

func main() {
	var (
		cowriePath   = flag.String("cowrie", "", "path to Cowrie JSONL log file")
		artifactsDir = flag.String("artifacts", "", "optional directory containing downloaded payload artifacts")
		ttyDir       = flag.String("tty-dir", "", "optional base directory containing Cowrie ttylog files")
		outPath      = flag.String("out", "", "optional file path to write JSON reports (defaults to stdout)")
		useSandbox   = flag.Bool("sandbox", false, "enable air-gapped Docker sandbox for binary decompilation")
	)
	flag.Parse()

	logger := observability.NewLogger(os.Stderr)
	if *cowriePath == "" {
		logger.Error("-cowrie flag is required")
		os.Exit(2)
	}

	f, err := os.Open(*cowriePath)
	if err != nil {
		logger.Error("open cowrie log failed", "path", *cowriePath, "error", err)
		os.Exit(1)
	}
	defer func() { _ = f.Close() }()

	ctx := context.Background()

	var aiProvider pipeline.AIProvider = &pipeline.MockAIProvider{}
	if endpoint := os.Getenv("CRAWLER_LLM_ENDPOINT"); endpoint != "" {
		p, err := pipeline.NewOpenAICompatibleProvider(pipeline.OpenAICompatibleConfig{
			Endpoint: endpoint,
			APIKey:   os.Getenv("CRAWLER_LLM_API_KEY"),
			Model:    os.Getenv("CRAWLER_LLM_MODEL"),
		})
		if err != nil {
			logger.Error("init llm provider failed", "error", err)
			os.Exit(1)
		}
		aiProvider = p
	}

	staticAnalyzer := &pipeline.StaticAnalyzer{}
	if *useSandbox {
		runner, err := pipeline.NewDockerSandboxRunner(pipeline.DefaultSandboxConfig(), nil)
		if err != nil {
			logger.Error("init docker sandbox failed", "error", err)
			os.Exit(1)
		}
		staticAnalyzer.Sandbox = runner
	}

	orch, err := pipeline.NewOrchestrator(pipeline.NewMemoryDedupStore(), staticAnalyzer, aiProvider, logger)
	if err != nil {
		logger.Error("init orchestrator failed", "error", err)
		os.Exit(1)
	}
	if *artifactsDir != "" {
		orch.Artifacts = pipeline.DirArtifactLoader{Dir: *artifactsDir}
	}
	if *ttyDir != "" {
		orch.TTY = pipeline.DirTTYLoader{BaseDir: *ttyDir}
	}

	reports := make([]pipeline.PipelineReport, 0)
	queue := streamJobQueue{
		process: func(ctx context.Context, job pipeline.AnalysisJob) error {
			rep, err := orch.ProcessJob(ctx, job)
			if err != nil {
				return fmt.Errorf("process job %s: %w", job.JobID, err)
			}
			reports = append(reports, rep)
			return nil
		},
	}

	sz, err := pipeline.NewSessionizer(queue, pipeline.SessionizerConfig{})
	if err != nil {
		logger.Error("init sessionizer failed", "error", err)
		os.Exit(1)
	}

	if _, err := sz.IngestJSONL(ctx, f); err != nil {
		logger.Error("ingest cowrie jsonl failed", "error", err)
		os.Exit(1)
	}

	outBytes, err := json.MarshalIndent(reports, "", "  ")
	if err != nil {
		logger.Error("marshal reports failed", "error", err)
		os.Exit(1)
	}

	if *outPath != "" {
		if err := os.WriteFile(*outPath, outBytes, 0o600); err != nil {
			logger.Error("write output file failed", "path", *outPath, "error", err)
			os.Exit(1)
		}
		logger.Info("pipeline complete", "reports", len(reports), "out", *outPath)
		return
	}
	fmt.Println(string(outBytes))
}
