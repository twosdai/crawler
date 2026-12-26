package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
)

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
	queue := pipeline.NewMemoryJobQueue(256)
	sz, err := pipeline.NewSessionizer(queue, pipeline.SessionizerConfig{})
	if err != nil {
		logger.Error("init sessionizer failed", "error", err)
		os.Exit(1)
	}

	jobs, err := sz.IngestJSONL(ctx, f)
	if err != nil {
		logger.Error("ingest cowrie jsonl failed", "error", err)
		os.Exit(1)
	}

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

	reports := make([]pipeline.PipelineReport, 0, len(jobs))
	for _, job := range jobs {
		rep, err := orch.ProcessJob(ctx, job)
		if err != nil {
			logger.Error("process job failed", "job_id", job.JobID, "error", err)
			os.Exit(1)
		}
		reports = append(reports, rep)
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
