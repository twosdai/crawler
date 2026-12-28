package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/storage"
)

type functionStore interface {
	SavePayloadFunctions(context.Context, string, []storage.Function) error
}

var shaPrefix = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

func runBackfill(ctx context.Context, opts options, databaseURL string, logger *slog.Logger) error {
	if databaseURL == "" || !opts.sandbox {
		return errors.New("-backfill-functions requires DATABASE_URL and -sandbox")
	}
	prefix := strings.ToLower(opts.backfillPayload)
	if prefix != "" && !shaPrefix.MatchString(prefix) {
		return errors.New("-function-payload-prefix must contain 12–64 hexadecimal characters")
	}
	artifacts, err := newArtifactLoader(opts, nil, 0, time.Second)
	if err != nil {
		return fmt.Errorf("init artifact loader: %w", err)
	}
	if artifacts == nil {
		return errors.New("-backfill-functions requires -artifacts or S3 artifact settings")
	}
	runner, err := pipeline.NewDockerSandboxRunner(pipeline.DefaultSandboxConfig(), nil)
	if err != nil {
		return fmt.Errorf("init Docker sandbox: %w", err)
	}
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	db, err := storage.OpenPostgres(startup, databaseURL)
	cancel()
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	store := storage.NewPostgresStore(db)
	if prefix != "" {
		sha, err := store.NativePayloadByPrefix(ctx, prefix)
		if err != nil {
			return fmt.Errorf("find native payload matching %s: %w", prefix, err)
		}
		return backfillFunctions(ctx, store, artifacts, runner, logger, []string{sha})
	}
	hashes, err := store.PayloadsWithoutFunctions(ctx)
	if err != nil {
		return err
	}
	return backfillFunctions(ctx, store, artifacts, runner, logger, hashes)
}

// backfillFunctions decompiles stored binaries in the sandbox. A payload that
// cannot be processed is logged and skipped so the others are still indexed.
func backfillFunctions(ctx context.Context, store functionStore, artifacts pipeline.ArtifactLoader, sandbox pipeline.SandboxRunner, logger *slog.Logger, hashes []string) error {
	indexed, failed := 0, 0
	for _, hash := range hashes {
		if err := ctx.Err(); err != nil {
			return err
		}
		functions, err := decompileStored(ctx, artifacts, sandbox, hash)
		if err == nil {
			err = store.SavePayloadFunctions(ctx, hash, functions)
		}
		if err != nil {
			failed++
			logger.Warn("function backfill failed", "sha256", hash, "error", err)
			continue
		}
		indexed++
		logger.Info("functions indexed", "sha256", hash, "functions", len(functions))
	}
	logger.Info("function backfill complete", "indexed", indexed, "failed", failed)
	if failed > 0 {
		return fmt.Errorf("%d of %d payloads could not be indexed", failed, len(hashes))
	}
	return nil
}

func decompileStored(ctx context.Context, artifacts pipeline.ArtifactLoader, sandbox pipeline.SandboxRunner, hash string) ([]storage.Function, error) {
	name, data, err := artifacts.Load(ctx, hash)
	if err != nil {
		return nil, err
	}
	if digest := sha256.Sum256(data); hex.EncodeToString(digest[:]) != hash {
		return nil, errors.New("artifact does not match its digest")
	}
	result, err := sandbox.Decompile(ctx, pipeline.DetectPayloadFormat(name, data), name, data)
	if err != nil {
		return nil, err
	}
	if len(result.Functions) == 0 {
		return nil, fmt.Errorf("%s produced no function export", result.Tool)
	}
	return result.Functions, nil
}
