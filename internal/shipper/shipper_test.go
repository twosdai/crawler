package shipper

import (
	"encoding/hex"
	"testing"
)

func TestConfigValidate(t *testing.T) {
	for _, tt := range []struct {
		dir     string
		wantErr bool
	}{
		{"/var/spool/crawler", false},
		{"", true},
		{" \t", true},
	} {
		if err := (Config{SpoolDir: tt.dir}).Validate(); (err != nil) != tt.wantErr {
			t.Errorf("Validate(%q) returned %v; want error: %t", tt.dir, err, tt.wantErr)
		}
	}
}

func TestPayloadDigest(t *testing.T) {
	for _, tt := range []struct{ payload, digest string }{
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	} {
		got := PayloadDigest([]byte(tt.payload))
		if hex.EncodeToString(got[:]) != tt.digest {
			t.Errorf("PayloadDigest(%q) = %x, want %s", tt.payload, got, tt.digest)
		}
	}
}
