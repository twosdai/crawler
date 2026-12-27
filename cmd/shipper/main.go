package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/shipper"
)

func main() {
	var s3 shipper.S3Options
	var (
		spoolDir    = flag.String("spool", "", "honeypot artifact spool directory to watch")
		destDir     = flag.String("dest", "", "local object store destination directory")
		sensorID    = flag.String("sensor", "local-sensor", "sensor identifier attached to uploaded metadata")
		prefix      = flag.String("prefix", "crawler", "object key prefix")
		keyFile     = flag.String("key-file", "", "optional path to file containing 64-char hex AES-256-GCM key (or set CRAWLER_SHIPPER_KEY_HEX)")
		deleteOK    = flag.Bool("delete", false, "delete local spool files after confirmed upload")
		once        = flag.Bool("once", true, "ship one batch and exit instead of polling")
		interval    = flag.Duration("interval", 5*time.Second, "poll interval when -once=false")
		settleAge   = flag.Duration("settle-age", shipper.DefaultSettleAge, "minimum stable time and modification age before shipping (0 disables)")
		region      = flag.String("region", "", "region label for sensor heartbeat metrics")
		metricsAddr = flag.String("metrics-addr", "", "optional HTTP address for /metrics and /healthz")
	)
	s3.BindFlags(flag.CommandLine)
	flag.Parse()

	logger := observability.NewServiceLogger(os.Stdout, "crawler-shipper", observability.ParseLogLevel(os.Getenv("LOG_LEVEL")))
	if *spoolDir == "" {
		logger.Error("-spool is required")
		os.Exit(2)
	}

	store, key, err := openStore(*destDir, *keyFile, s3, nil)
	if err != nil {
		logger.Error("init artifact store failed", "error", err)
		os.Exit(1)
	}

	reg := observability.NewRegistry()
	s, err := shipper.New(shipper.Config{
		SpoolDir:          *spoolDir,
		SensorID:          *sensorID,
		Prefix:            *prefix,
		EncryptionKey:     key,
		DeleteAfterUpload: *deleteOK,
		PollInterval:      *interval,
		SettleAge:         *settleAge,
		Region:            *region,
		Metrics:           reg,
	}, store, logger)
	if err != nil {
		logger.Error("init shipper failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	closeMetrics, err := observability.StartMetricsServer(*metricsAddr, reg, logger)
	if err != nil {
		logger.Error("start metrics server", "error", err)
		os.Exit(1)
	}
	defer closeMetrics()

	if *once {
		records, err := scanBatch(ctx, s, *settleAge)
		if err != nil {
			logger.Error("shipper scan failed", "error", err)
			os.Exit(1)
		}
		out, _ := json.MarshalIndent(records, "", "  ")
		fmt.Println(string(out))
		return
	}

	if err := s.Run(ctx); err != nil && ctx.Err() == nil {
		logger.Error("shipper stopped with error", "error", err)
		os.Exit(1)
	}
}

func scanBatch(ctx context.Context, s *shipper.Shipper, settleAge time.Duration) ([]shipper.ArtifactRecord, error) {
	records, err := s.ScanOnce(ctx)
	if err != nil || settleAge == 0 {
		return records, err
	}
	timer := time.NewTimer(settleAge)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return s.ScanOnce(ctx)
	}
}

func openStore(dest, keyFile string, s3 shipper.S3Options, client *http.Client) (shipper.ObjectStore, []byte, error) {
	if (dest != "") == s3.Enabled() {
		return nil, nil, errors.New("configure exactly one of -dest or S3")
	}
	if s3.Enabled() {
		store, key, err := s3.Open(keyFile, client)
		return store, key, err
	}
	key, err := shipper.LoadEncryptionKey(keyFile)
	if err != nil {
		return nil, nil, err
	}
	store, err := shipper.NewLocalStore(dest)
	return store, key, err
}
