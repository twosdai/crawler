package shipper

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/twosdai/crawler/internal/observability"
)

const (
	defaultMaxFileSizeBytes int64 = 100 << 20 // 100 MiB
	defaultPollInterval           = 5 * time.Second
	aes256KeySize                 = 32
)

// DefaultSettleAge is the minimum file stability and modification age used by the CLI.
const DefaultSettleAge = 15 * time.Second

// Config controls how the artifact shipper scans, encrypts, and uploads payloads.
type Config struct {
	SpoolDir          string
	SensorID          string
	Prefix            string
	EncryptionKey     []byte
	DeleteAfterUpload bool
	MaxFileSizeBytes  int64
	PollInterval      time.Duration
	SettleAge         time.Duration // Zero disables stability checks.
	Region            string
	Metrics           *observability.Registry
}

// Validate checks that the shipper configuration is internally consistent.
func (c Config) Validate() error {
	if strings.TrimSpace(c.SpoolDir) == "" {
		return errors.New("spool directory must not be blank")
	}
	if len(c.EncryptionKey) != 0 && len(c.EncryptionKey) != aes256KeySize {
		return fmt.Errorf("encryption key must be %d bytes for AES-256-GCM, got %d", aes256KeySize, len(c.EncryptionKey))
	}
	if c.MaxFileSizeBytes < 0 {
		return errors.New("max file size must not be negative")
	}
	if c.PollInterval < 0 {
		return errors.New("poll interval must not be negative")
	}
	if c.SettleAge < 0 {
		return errors.New("settle age must not be negative")
	}
	return nil
}

// PayloadDigest returns the SHA-256 digest of a raw payload.
func PayloadDigest(payload []byte) [sha256.Size]byte {
	return sha256.Sum256(payload)
}

func LoadEncryptionKey(keyFile string) ([]byte, error) {
	raw := strings.TrimSpace(os.Getenv("CRAWLER_SHIPPER_KEY_HEX"))
	if strings.TrimSpace(keyFile) != "" {
		data, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read key file: %w", err)
		}
		raw = strings.TrimSpace(string(data))
		if raw == "" {
			return nil, errors.New("key file is empty")
		}
	}
	if raw == "" {
		return nil, nil
	}
	key, err := hex.DecodeString(raw)
	if err != nil || len(key) != aes256KeySize {
		return nil, errors.New("shipper encryption key must contain 64 hex characters")
	}
	return key, nil
}

// EncryptPayload encrypts plaintext with AES-256-GCM and prepends a random nonce.
func EncryptPayload(key, plaintext []byte) ([]byte, error) {
	if len(key) != aes256KeySize {
		return nil, fmt.Errorf("encryption key must be %d bytes, got %d", aes256KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

// DecryptPayload decrypts a payload produced by EncryptPayload.
func DecryptPayload(key, ciphertext []byte) ([]byte, error) {
	if len(key) != aes256KeySize {
		return nil, fmt.Errorf("encryption key must be %d bytes, got %d", aes256KeySize, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create gcm: %w", err)
	}
	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext shorter than nonce")
	}
	nonce, body := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt payload: %w", err)
	}
	return plaintext, nil
}

// ObjectMetadata describes an uploaded artifact object.
type ObjectMetadata struct {
	SHA256       string    `json:"sha256"`
	SensorID     string    `json:"sensor_id"`
	OriginalName string    `json:"original_name"`
	SizeBytes    int64     `json:"size_bytes"`
	Encrypted    bool      `json:"encrypted"`
	ContentType  string    `json:"content_type"`
	UploadedAt   time.Time `json:"uploaded_at"`
}

// ObjectStore is the storage backend used by the artifact shipper (S3-compatible or local).
type ObjectStore interface {
	Exists(ctx context.Context, key string) (bool, error)
	Put(ctx context.Context, key string, data []byte, meta ObjectMetadata) error
}

// ArtifactRecord summarizes the shipping outcome for a single spool file.
type ArtifactRecord struct {
	OriginalPath string    `json:"original_path"`
	OriginalName string    `json:"original_name"`
	SHA256       string    `json:"sha256"`
	ObjectKey    string    `json:"object_key"`
	SizeBytes    int64     `json:"size_bytes"`
	Encrypted    bool      `json:"encrypted"`
	Deduplicated bool      `json:"deduplicated"`
	Deleted      bool      `json:"deleted"`
	ShippedAt    time.Time `json:"shipped_at"`
}

// Shipper watches a honeypot download spool directory and ships hashed, encrypted payloads.
type Shipper struct {
	cfg      Config
	store    ObjectStore
	logger   *slog.Logger
	now      func() time.Time
	observed map[string]fileObservation
}

type fileObservation struct {
	info  os.FileInfo
	since time.Time
}

var errArtifactChanged = errors.New("artifact changed during scan")

// New creates a validated Shipper instance.
func New(cfg Config, store ObjectStore, logger *slog.Logger) (*Shipper, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("object store must not be nil")
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.MaxFileSizeBytes == 0 {
		cfg.MaxFileSizeBytes = defaultMaxFileSizeBytes
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = defaultPollInterval
	}
	if strings.TrimSpace(cfg.SensorID) == "" {
		cfg.SensorID = "unknown-sensor"
	}
	// Copy key so caller mutations do not affect the shipper.
	if len(cfg.EncryptionKey) > 0 {
		keyCopy := make([]byte, len(cfg.EncryptionKey))
		copy(keyCopy, cfg.EncryptionKey)
		cfg.EncryptionKey = keyCopy
	}
	return &Shipper{
		cfg:    cfg,
		store:  store,
		logger: logger,
		now:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// ObjectKeyForDigest builds a deterministic sharded object key for a SHA-256 hex digest.
// When encryption is enabled, the key includes a short key fingerprint so key rotation
// stores a copy readable under the new key rather than deduplicating against an old-key object.
func (s *Shipper) ObjectKeyForDigest(sha256Hex string) string {
	return ObjectKeyForDigest(s.cfg.Prefix, s.cfg.EncryptionKey, sha256Hex)
}

// ObjectKeyForDigest computes the same storage key for upload and lookup.
func ObjectKeyForDigest(prefix string, encryptionKey []byte, sha256Hex string) string {
	ext := ".bin"
	if len(encryptionKey) > 0 {
		keySum := sha256.Sum256(encryptionKey)
		ext = "." + hex.EncodeToString(keySum[:4]) + ".enc"
	}
	prefix = strings.Trim(prefix, "/")
	var shard string
	if len(sha256Hex) >= 4 {
		shard = path.Join(sha256Hex[:2], sha256Hex[2:4], sha256Hex+ext)
	} else {
		shard = sha256Hex + ext
	}
	if prefix == "" {
		return path.Join("artifacts", shard)
	}
	return path.Join(prefix, "artifacts", shard)
}

// ScanOnce scans the configured spool directory and ships all eligible files.
func (s *Shipper) ScanOnce(ctx context.Context) ([]ArtifactRecord, error) {
	entries, err := os.ReadDir(s.cfg.SpoolDir)
	if err != nil {
		return nil, fmt.Errorf("read spool dir %q: %w", s.cfg.SpoolDir, err)
	}
	now := s.now()
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.RecordSensorHeartbeat(s.cfg.SensorID, s.cfg.Region, now)
	}
	previous := s.observed
	if s.cfg.SettleAge > 0 {
		s.observed = make(map[string]fileObservation)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	var records []ArtifactRecord
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return records, err
		}
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".part") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return records, fmt.Errorf("stat %q: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > s.cfg.MaxFileSizeBytes {
			s.logger.Warn("skipping oversized artifact",
				"file", name,
				"size_bytes", info.Size(),
				"max_bytes", s.cfg.MaxFileSizeBytes,
			)
			continue
		}

		fullPath := filepath.Join(s.cfg.SpoolDir, name)
		if s.cfg.SettleAge > 0 {
			last, seen := previous[fullPath]
			if !seen || !sameFileVersion(info, last.info) {
				s.observed[fullPath] = fileObservation{info: info, since: now}
				continue
			}
			s.observed[fullPath] = last
			if now.Sub(last.since) < s.cfg.SettleAge || now.Sub(info.ModTime()) < s.cfg.SettleAge {
				continue
			}
		}
		rec, err := s.shipFile(ctx, fullPath, name, info)
		if errors.Is(err, errArtifactChanged) {
			delete(s.observed, fullPath)
			continue
		}
		if s.cfg.Metrics != nil {
			status := "ok"
			if err != nil {
				status = "error"
			}
			s.cfg.Metrics.RecordArtifactShipped(s.cfg.SensorID, status)
		}
		if err != nil {
			return records, err
		}
		records = append(records, rec)
	}
	return records, nil
}

func sameFileVersion(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func (s *Shipper) shipFile(ctx context.Context, fullPath, name string, observed os.FileInfo) (ArtifactRecord, error) {
	raw, err := os.ReadFile(fullPath)
	if err != nil {
		if s.cfg.SettleAge > 0 && errors.Is(err, os.ErrNotExist) {
			return ArtifactRecord{}, errArtifactChanged
		}
		return ArtifactRecord{}, fmt.Errorf("read artifact %q: %w", fullPath, err)
	}
	if s.cfg.SettleAge > 0 {
		current, err := os.Lstat(fullPath)
		if errors.Is(err, os.ErrNotExist) || (err == nil && (!sameFileVersion(observed, current) || int64(len(raw)) != current.Size())) {
			return ArtifactRecord{}, errArtifactChanged
		}
		if err != nil {
			return ArtifactRecord{}, fmt.Errorf("restat artifact %q: %w", fullPath, err)
		}
	}
	digest := PayloadDigest(raw)
	shaHex := hex.EncodeToString(digest[:])
	key := s.ObjectKeyForDigest(shaHex)

	exists, err := s.store.Exists(ctx, key)
	if err != nil {
		return ArtifactRecord{}, fmt.Errorf("check object %q: %w", key, err)
	}

	encrypted := len(s.cfg.EncryptionKey) > 0
	shippedAt := s.now()

	if !exists {
		body := raw
		contentType := "application/octet-stream"
		if encrypted {
			body, err = EncryptPayload(s.cfg.EncryptionKey, raw)
			if err != nil {
				return ArtifactRecord{}, fmt.Errorf("encrypt artifact %q: %w", name, err)
			}
			contentType = "application/vnd.crawler.encrypted+aes256gcm"
		}
		meta := ObjectMetadata{
			SHA256:       shaHex,
			SensorID:     s.cfg.SensorID,
			OriginalName: name,
			SizeBytes:    int64(len(raw)),
			Encrypted:    encrypted,
			ContentType:  contentType,
			UploadedAt:   shippedAt,
		}
		if err := s.store.Put(ctx, key, body, meta); err != nil {
			return ArtifactRecord{}, fmt.Errorf("upload artifact %q to %q: %w", name, key, err)
		}
	}

	deleted := false
	if s.cfg.DeleteAfterUpload && (s.cfg.SettleAge == 0 || fileStillMatches(fullPath, observed)) {
		if err := os.Remove(fullPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return ArtifactRecord{}, fmt.Errorf("remove shipped artifact %q: %w", fullPath, err)
		}
		deleted = true
	}

	rec := ArtifactRecord{
		OriginalPath: fullPath,
		OriginalName: name,
		SHA256:       shaHex,
		ObjectKey:    key,
		SizeBytes:    int64(len(raw)),
		Encrypted:    encrypted,
		Deduplicated: exists,
		Deleted:      deleted,
		ShippedAt:    shippedAt,
	}
	s.logger.Info("artifact shipped",
		"sensor_id", s.cfg.SensorID,
		"file", name,
		"sha256", shaHex,
		"object_key", key,
		"size_bytes", rec.SizeBytes,
		"encrypted", encrypted,
		"deduplicated", exists,
		"deleted", deleted,
	)
	return rec, nil
}

func fileStillMatches(fullPath string, observed os.FileInfo) bool {
	current, err := os.Lstat(fullPath)
	return err == nil && sameFileVersion(observed, current)
}

// Run continuously scans the spool directory until ctx is cancelled.
func (s *Shipper) Run(ctx context.Context) error {
	if _, err := s.ScanOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
		s.logger.Error("initial spool scan failed", "error", err)
	}
	ticker := time.NewTicker(s.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := s.ScanOnce(ctx); err != nil && !errors.Is(err, context.Canceled) {
				s.logger.Error("spool scan failed", "error", err)
			}
		}
	}
}
