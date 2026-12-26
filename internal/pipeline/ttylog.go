package pipeline

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	TTYOpOpen  uint32 = 1
	TTYOpClose uint32 = 2
	TTYOpWrite uint32 = 3
	TTYOpExec  uint32 = 4

	TTYDirInput    uint32 = 1
	TTYDirOutput   uint32 = 2
	TTYDirInteract uint32 = 3

	ttyHeaderBytes   = 24
	maxTTYFrameBytes = 10 << 20 // 10 MiB safety cap per frame
)

// TTYFrame represents a single binary record from a Cowrie/UML ttylog recording.
type TTYFrame struct {
	Op        uint32    `json:"op"`
	TTY       uint32    `json:"tty"`
	Dir       uint32    `json:"dir"`
	Timestamp time.Time `json:"timestamp"`
	Data      []byte    `json:"data,omitempty"`
}

// ParseTTYLog decodes a Cowrie/UML binary ttylog stream (little-endian <IIIIII header + payload).
func ParseTTYLog(r io.Reader) ([]TTYFrame, error) {
	var frames []TTYFrame
	var hdr [ttyHeaderBytes]byte

	for {
		_, err := io.ReadFull(r, hdr[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read ttylog header: %w", err)
		}

		op := binary.LittleEndian.Uint32(hdr[0:4])
		tty := binary.LittleEndian.Uint32(hdr[4:8])
		length := binary.LittleEndian.Uint32(hdr[8:12])
		dir := binary.LittleEndian.Uint32(hdr[12:16])
		sec := binary.LittleEndian.Uint32(hdr[16:20])
		usec := binary.LittleEndian.Uint32(hdr[20:24])

		if length > maxTTYFrameBytes {
			return nil, fmt.Errorf("ttylog frame length %d exceeds limit %d", length, maxTTYFrameBytes)
		}

		var data []byte
		if length > 0 {
			data = make([]byte, length)
			if _, err := io.ReadFull(r, data); err != nil {
				return nil, fmt.Errorf("read ttylog payload (%d bytes): %w", length, err)
			}
		}

		frames = append(frames, TTYFrame{
			Op:        op,
			TTY:       tty,
			Dir:       dir,
			Timestamp: time.Unix(int64(sec), int64(usec)*1000).UTC(),
			Data:      data,
		})
	}
	return frames, nil
}

// WriteTTYLog encodes TTYFrame records into Cowrie/UML binary ttylog format.
func WriteTTYLog(w io.Writer, frames []TTYFrame) error {
	var hdr [ttyHeaderBytes]byte
	for _, f := range frames {
		if len(f.Data) > maxTTYFrameBytes {
			return fmt.Errorf("ttylog frame payload %d exceeds limit %d", len(f.Data), maxTTYFrameBytes)
		}
		sec := uint32(0)
		usec := uint32(0)
		if !f.Timestamp.IsZero() && f.Timestamp.Unix() >= 0 {
			sec = uint32(f.Timestamp.Unix())
			usec = uint32(f.Timestamp.Nanosecond() / 1000)
		}
		binary.LittleEndian.PutUint32(hdr[0:4], f.Op)
		binary.LittleEndian.PutUint32(hdr[4:8], f.TTY)
		binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(f.Data)))
		binary.LittleEndian.PutUint32(hdr[12:16], f.Dir)
		binary.LittleEndian.PutUint32(hdr[16:20], sec)
		binary.LittleEndian.PutUint32(hdr[20:24], usec)

		if _, err := w.Write(hdr[:]); err != nil {
			return fmt.Errorf("write ttylog header: %w", err)
		}
		if len(f.Data) > 0 {
			if _, err := w.Write(f.Data); err != nil {
				return fmt.Errorf("write ttylog payload: %w", err)
			}
		}
	}
	return nil
}

// BuildTranscript reconstructs a readable terminal transcript from TTY write frames.
func BuildTranscript(frames []TTYFrame) string {
	var b strings.Builder
	for _, f := range frames {
		if f.Op != TTYOpWrite || len(f.Data) == 0 {
			continue
		}
		switch f.Dir {
		case TTYDirOutput:
			b.Write(f.Data)
		case TTYDirInput:
			b.Write(f.Data)
		}
	}
	return b.String()
}
