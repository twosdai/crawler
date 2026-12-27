package shipper

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// LocalStore stores shipped artifacts and JSON metadata sidecars on the local filesystem.
type LocalStore struct {
	BaseDir string
}

// NewLocalStore creates a LocalStore rooted at baseDir.
func NewLocalStore(baseDir string) (*LocalStore, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("local store base directory must not be blank")
	}
	abs, err := filepath.Abs(baseDir)
	if err != nil {
		return nil, fmt.Errorf("resolve base dir: %w", err)
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, fmt.Errorf("create base dir: %w", err)
	}
	return &LocalStore{BaseDir: abs}, nil
}

func (l *LocalStore) resolvePath(key string) (string, error) {
	clean := path.Clean("/" + strings.ReplaceAll(key, "\\", "/"))
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" || rel == "." {
		return "", errors.New("object key must not be empty")
	}
	target := filepath.Join(l.BaseDir, filepath.FromSlash(rel))
	if !strings.HasPrefix(target, l.BaseDir+string(filepath.Separator)) {
		return "", fmt.Errorf("object key %q escapes base directory", key)
	}
	return target, nil
}

// Exists checks whether both the object payload and its metadata sidecar exist on disk.
func (l *LocalStore) Exists(_ context.Context, key string) (bool, error) {
	target, err := l.resolvePath(key)
	if err != nil {
		return false, err
	}
	for _, p := range []string{target, target + ".meta.json"} {
		if _, err := os.Stat(p); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return false, nil
			}
			return false, err
		}
	}
	return true, nil
}

// Put writes the metadata sidecar and then the object payload atomically.
func (l *LocalStore) Put(_ context.Context, key string, data []byte, meta ObjectMetadata) error {
	target, err := l.resolvePath(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return fmt.Errorf("create object dir: %w", err)
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal metadata: %w", err)
	}
	if err := atomicWriteFile(target+".meta.json", metaBytes, 0o600); err != nil {
		return err
	}
	return atomicWriteFile(target, data, 0o600)
}

func atomicWriteFile(target string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".shipper-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false
	if dir, err := os.Open(filepath.Dir(target)); err == nil {
		syncErr := dir.Sync()
		_ = dir.Close()
		if syncErr != nil {
			return fmt.Errorf("sync target dir: %w", syncErr)
		}
	}
	return nil
}

// S3Config configures an S3-compatible object store (such as Hetzner Object Storage).
type S3Config struct {
	Endpoint  string
	Region    string
	Bucket    string
	AccessKey string
	SecretKey string
	Client    *http.Client
}

// S3HTTPStore uploads artifacts to an S3-compatible HTTP endpoint using AWS SigV4.
type S3HTTPStore struct {
	endpoint  *url.URL
	region    string
	bucket    string
	accessKey string
	secretKey string
	client    *http.Client
	now       func() time.Time
}

// NewS3HTTPStore creates an S3HTTPStore after validating required connection parameters.
func NewS3HTTPStore(cfg S3Config) (*S3HTTPStore, error) {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return nil, errors.New("s3 endpoint must not be blank")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid s3 endpoint %q", cfg.Endpoint)
	}
	if strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("s3 bucket must not be blank")
	}
	if strings.TrimSpace(cfg.AccessKey) == "" || strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, errors.New("s3 access key and secret key must not be blank")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "eu-central"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &S3HTTPStore{
		endpoint:  u,
		region:    region,
		bucket:    strings.Trim(cfg.Bucket, "/"),
		accessKey: cfg.AccessKey,
		secretKey: cfg.SecretKey,
		client:    client,
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

func (s *S3HTTPStore) objectURL(key string) string {
	base := *s.endpoint
	cleanKey := strings.TrimPrefix(path.Clean("/"+key), "/")
	base.Path = path.Join("/", base.Path, s.bucket, cleanKey)
	return base.String()
}

// Exists sends a signed HEAD request to check if the object already exists.
func (s *S3HTTPStore) Exists(ctx context.Context, key string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, s.objectURL(key), nil)
	if err != nil {
		return false, err
	}
	s.signRequest(req, nil)

	resp, err := s.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("s3 head %q: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("s3 head %q returned status %d", key, resp.StatusCode)
	}
}

// GetEncryptedArtifact downloads the encrypted object addressed by the plaintext digest.
func (s *S3HTTPStore) GetEncryptedArtifact(ctx context.Context, prefix string, encryptionKey []byte, digest string) (string, []byte, error) {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if decoded, err := hex.DecodeString(digest); err != nil || len(decoded) != sha256.Size {
		return "", nil, errors.New("invalid artifact SHA-256")
	}
	if len(encryptionKey) != aes256KeySize {
		return "", nil, errors.New("an AES-256 encryption key is required for S3 artifacts")
	}
	key := ObjectKeyForDigest(prefix, encryptionKey, digest)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.objectURL(key), nil)
	if err != nil {
		return "", nil, err
	}
	s.signRequest(req, nil)
	resp, err := s.client.Do(req)
	if err != nil {
		return "", nil, fmt.Errorf("s3 get %q: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil, os.ErrNotExist
	}
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("s3 get %q returned status %d", key, resp.StatusCode)
	}
	if resp.Header.Get("X-Amz-Meta-Encrypted") != "aes-256-gcm" {
		return "", nil, errors.New("S3 artifact is not marked encrypted")
	}
	const maxCiphertext = defaultMaxFileSizeBytes + 28 // 12-byte GCM nonce and 16-byte tag
	ciphertext, err := io.ReadAll(io.LimitReader(resp.Body, maxCiphertext+1))
	if err != nil {
		return "", nil, fmt.Errorf("read S3 artifact: %w", err)
	}
	if int64(len(ciphertext)) > maxCiphertext {
		return "", nil, errors.New("S3 artifact exceeds the size limit")
	}
	raw, err := DecryptPayload(encryptionKey, ciphertext)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != digest {
		return "", nil, errors.New("S3 artifact SHA-256 does not match")
	}
	name := path.Base(resp.Header.Get("X-Amz-Meta-Original-Name"))
	if name == "." || name == "/" || name == ".." {
		name = digest
	}
	return name, raw, nil
}

// Put sends a signed PUT request with metadata headers to upload the object.
func (s *S3HTTPStore) Put(ctx context.Context, key string, data []byte, meta ObjectMetadata) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, s.objectURL(key), bytes.NewReader(data))
	if err != nil {
		return err
	}
	if meta.ContentType != "" {
		req.Header.Set("Content-Type", meta.ContentType)
	}
	req.Header.Set("X-Amz-Meta-Sha256", meta.SHA256)
	req.Header.Set("X-Amz-Meta-Sensor-Id", meta.SensorID)
	req.Header.Set("X-Amz-Meta-Original-Name", meta.OriginalName)
	if meta.Encrypted {
		req.Header.Set("X-Amz-Meta-Encrypted", "aes-256-gcm")
	}
	s.signRequest(req, data)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 put %q: %w", key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("s3 put %q returned status %d", key, resp.StatusCode)
	}
	return nil
}

func (s *S3HTTPStore) signRequest(req *http.Request, payload []byte) {
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	payloadHash := sha256.Sum256(payload)
	payloadHashHex := hex.EncodeToString(payloadHash[:])

	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHashHex)

	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req)
	canonicalRequest := strings.Join([]string{
		req.Method,
		req.URL.EscapedPath(),
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHashHex,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.region)
	crHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	signingKey := deriveSigningKey(s.secretKey, dateStamp, s.region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))
	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.accessKey, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
}

func buildCanonicalHeaders(req *http.Request) (string, string) {
	keys := make([]string, 0, len(req.Header)+1)
	vals := make(map[string]string, len(req.Header)+1)
	vals["host"] = req.URL.Host
	keys = append(keys, "host")
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "host" || lk == "authorization" {
			continue
		}
		trimmed := make([]string, len(v))
		for i := range v {
			trimmed[i] = strings.TrimSpace(v[i])
		}
		vals[lk] = strings.Join(trimmed, ",")
		keys = append(keys, lk)
	}
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(vals[k])
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(keys, ";")
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}
