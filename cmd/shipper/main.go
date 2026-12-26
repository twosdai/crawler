package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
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
		keyHex   = flag.String("key-hex", "", "optional 64-char hex AES-256-GCM encryption key")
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

	var key []byte
	if *keyHex != "" {
		var err error
		key, err = hex.DecodeString(*keyHex)
		if err != nil {
			logger.Error("invalid -key-hex", "error", err)
			os.Exit(2)
		}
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
