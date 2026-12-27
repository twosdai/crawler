package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/shipper"
)

func main() {
	var (
		spoolDir = flag.String("spool", "", "honeypot artifact spool directory to watch")
		destDir  = flag.String("dest", "", "local object store destination directory")
		sensorID = flag.String("sensor", "local-sensor", "sensor identifier attached to uploaded metadata")
		prefix   = flag.String("prefix", "crawler", "object key prefix")
		keyFile  = flag.String("key-file", "", "optional path to file containing 64-char hex AES-256-GCM key (or set CRAWLER_SHIPPER_KEY_HEX)")
		deleteOK = flag.Bool("delete", false, "delete local spool files after confirmed upload")
		once     = flag.Bool("once", true, "scan once and exit instead of polling")
		interval = flag.Duration("interval", 5*time.Second, "poll interval when -once=false")
	)
	flag.Parse()

	logger := observability.NewLogger(os.Stdout)
	if *spoolDir == "" || *destDir == "" {
		logger.Error("both -spool and -dest flags are required")
		os.Exit(2)
	}

	key, err := loadEncryptionKey(*keyFile)
	if err != nil {
		logger.Error("load encryption key failed", "error", err)
		os.Exit(2)
	}

	store, err := shipper.NewLocalStore(*destDir)
	if err != nil {
		logger.Error("init local store failed", "error", err)
		os.Exit(1)
	}

	s, err := shipper.New(shipper.Config{
		SpoolDir:          *spoolDir,
		SensorID:          *sensorID,
		Prefix:            *prefix,
		EncryptionKey:     key,
		DeleteAfterUpload: *deleteOK,
		PollInterval:      *interval,
	}, store, logger)
	if err != nil {
		logger.Error("init shipper failed", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		records, err := s.ScanOnce(ctx)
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

func loadEncryptionKey(keyFile string) ([]byte, error) {
	var rawHex string
	switch {
	case strings.TrimSpace(keyFile) != "":
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read key file: %w", err)
		}
		rawHex = strings.TrimSpace(string(data))
		if rawHex == "" {
			return nil, fmt.Errorf("key file %q is empty", keyFile)
		}
	case strings.TrimSpace(os.Getenv("CRAWLER_SHIPPER_KEY_HEX")) != "":
		rawHex = strings.TrimSpace(os.Getenv("CRAWLER_SHIPPER_KEY_HEX"))
	default:
		return nil, nil
	}
	key, err := hex.DecodeString(rawHex)
	if err != nil {
		return nil, fmt.Errorf("decode hex key: %w", err)
	}
	return key, nil
}
