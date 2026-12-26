package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
)

type Replayer interface {
	Replay(ctx context.Context, commands []string) ([]byte, error)
}

type Deduplicator interface {
	IsDuplicate(ctx context.Context, sequenceHash [sha256.Size]byte) (bool, error)
}

type Analyzer interface {
	Analyze(ctx context.Context, replay []byte) ([]byte, error)
}

func CommandSequenceHash(commands []string) [sha256.Size]byte {
	hash := sha256.New()
	var size [8]byte
	for _, command := range commands {
		binary.BigEndian.PutUint64(size[:], uint64(len(command)))
		hash.Write(size[:])
		hash.Write([]byte(command))
	}
	return [sha256.Size]byte(hash.Sum(nil))
}
