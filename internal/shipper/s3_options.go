package shipper

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// S3Options is the shared command-line configuration for encrypted artifact storage.
type S3Options struct {
	Endpoint, Region, Bucket string
}

func (o *S3Options) BindFlags(fs *flag.FlagSet) {
	fs.StringVar(&o.Endpoint, "s3-endpoint", "", "HTTPS endpoint for S3-compatible artifact storage")
	fs.StringVar(&o.Region, "s3-region", "", "S3 signing region (defaults to eu-central)")
	fs.StringVar(&o.Bucket, "s3-bucket", "", "S3 artifact bucket")
}

func (o S3Options) Enabled() bool {
	return o.Endpoint != "" || o.Region != "" || o.Bucket != ""
}

func (o S3Options) Open(keyFile string, client *http.Client) (*S3HTTPStore, []byte, error) {
	endpoint, err := url.Parse(o.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, nil, errors.New("S3 requires an HTTPS endpoint without credentials, query, or fragment")
	}
	if keyFile == "" && strings.TrimSpace(os.Getenv("CRAWLER_SHIPPER_KEY_HEX")) == "" {
		if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
			keyFile = filepath.Join(dir, "shipper-key")
		}
	}
	key, err := LoadEncryptionKey(keyFile)
	if err != nil {
		return nil, nil, err
	}
	if len(key) == 0 {
		return nil, nil, errors.New("S3 requires CRAWLER_SHIPPER_KEY_HEX or an encryption key file")
	}
	access, err := s3Credential("CRAWLER_S3_ACCESS_KEY", "s3-access-key")
	if err != nil {
		return nil, nil, err
	}
	secret, err := s3Credential("CRAWLER_S3_SECRET_KEY", "s3-secret-key")
	if err != nil {
		return nil, nil, err
	}
	store, err := NewS3HTTPStore(S3Config{
		Endpoint: o.Endpoint, Region: o.Region, Bucket: o.Bucket,
		AccessKey: access, SecretKey: secret, Client: client,
	})
	return store, key, err
}

func s3Credential(env, name string) (string, error) {
	if value := strings.TrimSpace(os.Getenv(env)); value != "" {
		return value, nil
	}
	if dir := os.Getenv("CREDENTIALS_DIRECTORY"); dir != "" {
		value, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", fmt.Errorf("read S3 credential %s: %w", name, err)
		}
		return strings.TrimSpace(string(value)), nil
	}
	return "", nil
}
