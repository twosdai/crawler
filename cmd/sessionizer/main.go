package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/twosdai/crawler/internal/observability"
	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/shipper"
	"github.com/twosdai/crawler/internal/storage"
)

type options struct {
	cowrie, spoolDir, keyFile, sensor, region, metricsAddr string
	interval                                               time.Duration
	once                                                   bool
}

func main() {
	var opts options
	flag.StringVar(&opts.cowrie, "cowrie", "", "path to a Cowrie JSONL file")
	flag.StringVar(&opts.spoolDir, "spool-dir", "", "shipper local object store or directory of Cowrie JSONL files")
	flag.StringVar(&opts.keyFile, "key-file", "", "path to the shipper's hex encryption key (or set CRAWLER_SHIPPER_KEY_HEX)")
	flag.StringVar(&opts.sensor, "sensor", "", "override the sensor identifier")
	flag.StringVar(&opts.region, "region", "", "region for queued jobs and heartbeat metrics")
	flag.StringVar(&opts.metricsAddr, "metrics-addr", "", "optional HTTP address for /metrics and /healthz")
	flag.DurationVar(&opts.interval, "interval", 5*time.Second, "poll interval when -once=false")
	flag.BoolVar(&opts.once, "once", true, "scan once and exit instead of polling")
	flag.Parse()

	logger := observability.NewServiceLogger(os.Stdout, "crawler-sessionizer", observability.ParseLogLevel(os.Getenv("LOG_LEVEL")))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, opts, os.Getenv("DATABASE_URL"), logger); err != nil && ctx.Err() == nil {
		logger.Error("sessionizer stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, opts options, databaseURL string, logger *slog.Logger) error {
	if (opts.cowrie == "") == (opts.spoolDir == "") {
		return errors.New("exactly one of -cowrie and -spool-dir is required")
	}
	if !opts.once && opts.interval <= 0 {
		return errors.New("-interval must be positive")
	}
	if databaseURL == "" {
		return errors.New("DATABASE_URL is required")
	}
	key, err := shipper.LoadEncryptionKey(opts.keyFile)
	if err != nil {
		return err
	}
	startup, cancel := context.WithTimeout(ctx, 15*time.Second)
	db, err := storage.OpenPostgres(startup, databaseURL)
	cancel()
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	reg := observability.NewRegistry()
	closeMetrics, err := observability.StartMetricsServer(opts.metricsAddr, reg, logger)
	if err != nil {
		return fmt.Errorf("start metrics server: %w", err)
	}
	defer closeMetrics()
	sz, err := pipeline.NewSessionizer(pipeline.NewPostgresJobQueue(db), pipeline.SessionizerConfig{Region: opts.region})
	if err != nil {
		return err
	}
	reader := spoolReader{sessionizer: sz, key: key, opts: opts, metrics: reg, logger: logger, seen: make(map[string]struct{})}
	logger.Info("starting sessionizer", "metrics_addr", opts.metricsAddr)
	if opts.once {
		return reader.scan(ctx)
	}
	ticker := time.NewTicker(opts.interval)
	defer ticker.Stop()
	for {
		if err := reader.scan(ctx); err != nil && ctx.Err() == nil {
			logger.Error("scan Cowrie input", "error", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type spoolReader struct {
	sessionizer  *pipeline.Sessionizer
	key          []byte
	opts         options
	metrics      *observability.Registry
	logger       *slog.Logger
	seen         map[string]struct{}
	cowrieFile   fs.FileInfo
	cowrieOffset int64
}

func (s *spoolReader) scan(ctx context.Context) error {
	if s.opts.cowrie != "" {
		if !s.opts.once {
			return s.ingestAppended(ctx)
		}
		return s.ingest(ctx, s.opts.cowrie, shipper.ObjectMetadata{})
	}
	var failures []error
	type spoolObject struct {
		path    string
		modTime time.Time
		meta    shipper.ObjectMetadata
	}
	var objects []spoolObject
	err := filepath.WalkDir(s.opts.spoolDir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		if _, ok := s.seen[path]; ok {
			return nil
		}
		var meta shipper.ObjectMetadata
		switch strings.ToLower(filepath.Ext(path)) {
		case ".jsonl":
		case ".bin", ".enc":
			data, err := os.ReadFile(path + ".meta.json")
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("read metadata for %q: %w", path, err))
				return nil
			}
			if err := json.Unmarshal(data, &meta); err != nil {
				failures = append(failures, fmt.Errorf("decode metadata for %q: %w", path, err))
				return nil
			}
			if !strings.EqualFold(filepath.Ext(meta.OriginalName), ".jsonl") {
				return nil
			}
		default:
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			failures = append(failures, fmt.Errorf("stat %q: %w", path, err))
		} else {
			objects = append(objects, spoolObject{path: path, modTime: info.ModTime(), meta: meta})
		}
		return nil
	})
	slices.SortFunc(objects, func(a, b spoolObject) int {
		if order := a.modTime.Compare(b.modTime); order != 0 {
			return order
		}
		return strings.Compare(a.path, b.path)
	})
	for _, obj := range objects {
		if ctx.Err() != nil {
			return errors.Join(append(failures, err, ctx.Err())...)
		}
		if err := s.ingest(ctx, obj.path, obj.meta); err != nil {
			failures = append(failures, fmt.Errorf("ingest %q: %w", obj.path, err))
		}
	}
	return errors.Join(append(failures, err)...)
}

func (s *spoolReader) ingestAppended(ctx context.Context) error {
	path := s.opts.cowrie
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	offset := s.cowrieOffset
	if s.cowrieFile == nil || !os.SameFile(s.cowrieFile, info) || info.Size() < offset {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	complete := bytes.LastIndexByte(data, '\n') + 1
	if complete > 0 {
		if err := s.ingestData(ctx, path, shipper.ObjectMetadata{}, data[:complete]); err != nil {
			return err
		}
	}
	s.cowrieFile, s.cowrieOffset = info, offset+int64(complete)
	return nil
}

func (s *spoolReader) ingest(ctx context.Context, path string, meta shipper.ObjectMetadata) error {
	if _, ok := s.seen[path]; ok {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := s.ingestData(ctx, path, meta, data); err != nil {
		return err
	}
	s.seen[path] = struct{}{}
	return nil
}

func (s *spoolReader) ingestData(ctx context.Context, path string, meta shipper.ObjectMetadata, data []byte) error {
	var err error
	if meta.Encrypted {
		data, err = shipper.DecryptPayload(s.key, data)
		if err != nil {
			return err
		}
	}
	events, err := pipeline.ParseCowrieJSONL(bytes.NewReader(data))
	if err != nil && s.opts.cowrie == "" && meta.OriginalName == "" && len(s.key) > 0 {
		plaintext, decryptErr := shipper.DecryptPayload(s.key, data)
		if decryptErr != nil {
			return decryptErr
		}
		events, err = pipeline.ParseCowrieJSONL(bytes.NewReader(plaintext))
	}
	if err != nil {
		return err
	}
	type labels struct{ sensor, protocol string }
	sessions := make(map[string]labels)
	for _, event := range events {
		l := sessions[event.Session]
		if l.sensor == "" {
			l.sensor = event.Sensor
		}
		if l.protocol == "" {
			l.protocol = event.Protocol
		}
		sessions[event.Session] = l
	}
	jobs := 0
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if event.Session == "" {
			continue
		}
		l := sessions[event.Session]
		sensor := s.opts.sensor
		if sensor == "" {
			sensor = l.sensor
		}
		if sensor == "" {
			sensor = meta.SensorID
		}
		if sensor == "" {
			sensor = "unknown-sensor"
		}
		event.Sensor = sensor
		job, err := s.sessionizer.IngestEvent(ctx, event)
		if err != nil {
			return err
		}
		if job != nil {
			jobs++
		}
		protocol := l.protocol
		if protocol == "" {
			protocol = "unknown"
		}
		s.metrics.RecordIngestion(sensor, protocol, 1)
		s.metrics.RecordSensorHeartbeat(sensor, s.opts.region, time.Now())
	}
	s.logger.Info("Cowrie input ingested", "object", path, "events", len(events), "jobs", jobs)
	return nil
}
