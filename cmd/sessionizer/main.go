package main

import (
	"bytes"
	"context"
	"crypto/sha256"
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
	stateFile                                              string
	interval                                               time.Duration
	once                                                   bool
}

type fileID struct {
	dev uint64
	ino uint64
}

func fileIdentity(info fs.FileInfo) (fileID, bool) {
	if info == nil {
		return fileID{}, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func sameFile(a, b fs.FileInfo) bool {
	if idA, okA := fileIdentity(a); okA {
		if idB, okB := fileIdentity(b); okB {
			return idA == idB
		}
	}
	return os.SameFile(a, b)
}

func main() {
	var opts options
	flag.StringVar(&opts.cowrie, "cowrie", "", "path to a Cowrie JSONL file")
	flag.StringVar(&opts.stateFile, "state-file", "", "checkpoint file for -cowrie with -once=false (default <cowrie>.sessionizer-state)")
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
	if err := run(ctx, opts, storage.Credential(os.Getenv, "database-url", "DATABASE_URL"), logger); err != nil && ctx.Err() == nil {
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
	reader := spoolReader{
		sessionizer:  sz,
		key:          key,
		opts:         opts,
		metrics:      reg,
		logger:       logger,
		seen:         make(map[string]struct{}),
		jsonlOffsets: make(map[fileID]jsonlState),
	}
	defer func() { _ = reader.Close() }()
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
	jsonlOffsets map[fileID]jsonlState
	cowrieHandle *os.File
	cowrieFile   fs.FileInfo
	cowrieOffset int64
	restored     bool
	saved        fileCheckpoint
}

type fileCheckpoint struct {
	id     fileID
	offset int64
}

func (s *spoolReader) Close() error {
	if s.cowrieHandle == nil {
		return nil
	}
	err := s.cowrieHandle.Close()
	s.cowrieHandle = nil
	s.cowrieFile = nil
	s.cowrieOffset = 0
	return err
}

func (s *spoolReader) scan(ctx context.Context) (scanErr error) {
	defer func() {
		if scanErr != nil && ctx.Err() == nil {
			s.metrics.RecordSessionizerScanError()
		}
	}()
	if s.opts.cowrie != "" {
		if !s.opts.once {
			return s.follow(ctx)
		}
		return s.ingest(ctx, s.opts.cowrie, shipper.ObjectMetadata{})
	}
	if s.jsonlOffsets == nil {
		s.jsonlOffsets = make(map[fileID]jsonlState)
	}
	var failures []error
	type spoolObject struct {
		path    string
		modTime time.Time
		meta    shipper.ObjectMetadata
		isJSONL bool
	}
	var objects []spoolObject
	presentInodes := make(map[fileID]struct{})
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
		var (
			meta    shipper.ObjectMetadata
			isJSONL bool
		)
		switch strings.ToLower(filepath.Ext(path)) {
		case ".jsonl":
			isJSONL = true
		case ".bin", ".enc":
			if _, ok := s.seen[path]; ok {
				return nil
			}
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
			if isJSONL {
				if id, ok := fileIdentity(info); ok {
					presentInodes[id] = struct{}{}
				}
			}
			objects = append(objects, spoolObject{path: path, modTime: info.ModTime(), meta: meta, isJSONL: isJSONL})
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
		var ingestErr error
		if obj.isJSONL {
			ingestErr = s.ingestJSONLByInode(ctx, obj.path)
		} else {
			ingestErr = s.ingest(ctx, obj.path, obj.meta)
		}
		if ingestErr != nil {
			failures = append(failures, fmt.Errorf("ingest %q: %w", obj.path, ingestErr))
		}
	}
	if err == nil && len(failures) == 0 {
		for id := range s.jsonlOffsets {
			if _, ok := presentInodes[id]; !ok {
				delete(s.jsonlOffsets, id)
			}
		}
	}
	return errors.Join(append(failures, err)...)
}

const jsonlFingerprintBytes = 256

type jsonlState struct {
	offset   int64
	headLen  int
	headHash [sha256.Size]byte
}

func fileHeadFingerprint(f *os.File, size int64) (int, [sha256.Size]byte, error) {
	n := int(min(size, jsonlFingerprintBytes))
	if n <= 0 {
		return 0, [sha256.Size]byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(n)), buf); err != nil {
		return 0, [sha256.Size]byte{}, err
	}
	return n, sha256.Sum256(buf), nil
}

func (s *spoolReader) ingestJSONLByInode(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	id, hasID := fileIdentity(info)
	if !hasID {
		return s.ingest(ctx, path, shipper.ObjectMetadata{})
	}
	state := s.jsonlOffsets[id]
	offset := state.offset
	if info.Size() < offset {
		offset = 0
	} else if offset > 0 && state.headLen > 0 {
		buf := make([]byte, state.headLen)
		if _, err := io.ReadFull(io.NewSectionReader(f, 0, int64(state.headLen)), buf); err != nil || sha256.Sum256(buf) != state.headHash {
			// Inode was recycled or overwritten in place with different content.
			offset = 0
		}
	}
	if info.Size() == offset {
		return nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	consumed := len(data)
	if err := s.ingestData(ctx, path, shipper.ObjectMetadata{}, data); err != nil {
		complete := bytes.LastIndexByte(data, '\n') + 1
		if complete <= 0 || complete == len(data) {
			return err
		}
		if retryErr := s.ingestData(ctx, path, shipper.ObjectMetadata{}, data[:complete]); retryErr != nil {
			return retryErr
		}
		consumed = complete
	}
	nextOffset := offset + int64(consumed)
	headLen, headHash, err := fileHeadFingerprint(f, nextOffset)
	if err != nil {
		return err
	}
	s.jsonlOffsets[id] = jsonlState{
		offset:   nextOffset,
		headLen:  headLen,
		headHash: headHash,
	}
	return nil
}

func (s *spoolReader) readFromOpenFile(ctx context.Context, f *os.File, path string, offset int64, drainAll bool) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return offset, err
	}
	if info.Size() < offset {
		offset = 0
	}
	if info.Size() == offset {
		return offset, nil
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return offset, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return offset, err
	}
	complete := bytes.LastIndexByte(data, '\n') + 1
	if drainAll && complete < len(data) && len(bytes.TrimSpace(data[complete:])) > 0 {
		complete = len(data)
	}
	if complete > 0 {
		if err := s.ingestData(ctx, path, shipper.ObjectMetadata{}, data[:complete]); err != nil {
			return offset, err
		}
	}
	return offset + int64(complete), nil
}

// follow ingests newly appended Cowrie lines and checkpoints the progress.
func (s *spoolReader) follow(ctx context.Context) error {
	if !s.restored {
		if err := s.restoreState(); err != nil {
			return err
		}
		s.restored = true
	}
	if err := s.ingestAppended(ctx); err != nil {
		return err
	}
	return s.saveState()
}

func (s *spoolReader) ingestAppended(ctx context.Context) error {
	path := s.opts.cowrie
	if s.cowrieHandle != nil {
		nextOffset, err := s.readFromOpenFile(ctx, s.cowrieHandle, path, s.cowrieOffset, false)
		if err != nil {
			return err
		}
		s.cowrieOffset = nextOffset

		pathInfo, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			// File was rotated away and the replacement has not been created yet.
			return nil
		}
		if err != nil {
			return err
		}
		if sameFile(s.cowrieFile, pathInfo) {
			s.cowrieFile = pathInfo
			return nil
		}

		// Inode changed: drain any final bytes written to the rotated file before switching.
		if nextOffset, err := s.readFromOpenFile(ctx, s.cowrieHandle, path, s.cowrieOffset, true); err != nil {
			// If the rotated file ended with a truncated/corrupt trailing line,
			// drain any remaining complete lines and switch to the replacement inode
			// so a malformed tail cannot permanently wedge rotation.
			nextComplete, completeErr := s.readFromOpenFile(ctx, s.cowrieHandle, path, s.cowrieOffset, false)
			if completeErr != nil {
				return completeErr
			}
			s.cowrieOffset = nextComplete
			s.logger.Warn("discarding unparseable tail on rotated cowrie log", "path", path, "offset", s.cowrieOffset, "error", err)
		} else {
			s.cowrieOffset = nextOffset
		}
		_ = s.Close()
	}

	f, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	s.cowrieHandle = f
	s.cowrieFile = info
	s.cowrieOffset = 0

	nextOffset, err := s.readFromOpenFile(ctx, f, path, 0, false)
	if err != nil {
		return err
	}
	s.cowrieOffset = nextOffset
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
		region := s.opts.region
		if region == "" {
			region = event.Region
		}
		s.metrics.RecordSensorHeartbeat(sensor, region, time.Now())
	}
	s.logger.Info("Cowrie input ingested", "object", path, "events", len(events), "jobs", jobs)
	return nil
}
