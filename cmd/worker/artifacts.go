package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/twosdai/crawler/internal/pipeline"
	"github.com/twosdai/crawler/internal/shipper"
)

type s3ArtifactLoader struct {
	local      pipeline.ArtifactLoader
	store      *shipper.S3HTTPStore
	key        []byte
	prefix     string
	wait, poll time.Duration
}

func newArtifactLoader(opts options, client *http.Client, wait, poll time.Duration) (pipeline.ArtifactLoader, error) {
	var local pipeline.ArtifactLoader
	if opts.artifacts != "" {
		local = pipeline.DirArtifactLoader{Dir: opts.artifacts}
	}
	if !opts.s3.Enabled() {
		return local, nil
	}
	store, key, err := opts.s3.Open(opts.keyFile, client)
	if err != nil {
		return nil, err
	}
	return s3ArtifactLoader{local: local, store: store, key: key, prefix: opts.s3Prefix, wait: wait, poll: poll}, nil
}

func (l s3ArtifactLoader) Load(ctx context.Context, digest string) (string, []byte, error) {
	if l.local != nil {
		if name, data, err := l.local.Load(ctx, digest); !errors.Is(err, os.ErrNotExist) {
			return name, data, err
		}
	}
	// Cowrie events and the shipper's payload scan run independently.
	deadline := time.Now().Add(l.wait)
	for {
		name, data, err := l.store.GetEncryptedArtifact(ctx, l.prefix, l.key, digest)
		if !errors.Is(err, os.ErrNotExist) || time.Until(deadline) <= l.poll {
			return name, data, err
		}
		timer := time.NewTimer(l.poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", nil, ctx.Err()
		case <-timer.C:
		}
	}
}
