package shipper

import (
	"crypto/sha256"
	"errors"
	"strings"
)

type Config struct {
	SpoolDir string
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.SpoolDir) == "" {
		return errors.New("spool directory must not be blank")
	}
	return nil
}

func PayloadDigest(payload []byte) [sha256.Size]byte {
	return sha256.Sum256(payload)
}
