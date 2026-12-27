package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/twosdai/crawler/internal/pipeline"
)

// stateVersion tells a checkpoint apart from any other JSON object, such as a Cowrie record.
const stateVersion = 1

// cowrieState is the on-disk checkpoint of direct Cowrie follow mode.
type cowrieState struct {
	Version     int                       `json:"crawler_sessionizer_state"`
	Dev         uint64                    `json:"dev"`
	Ino         uint64                    `json:"ino"`
	Offset      int64                     `json:"offset"`
	TargetDir   string                    `json:"target_dir,omitempty"`
	HeadLen     int                       `json:"head_len"`
	HeadHash    string                    `json:"head_hash"`
	Sessionizer pipeline.SessionizerState `json:"sessionizer"`
}

func (s *spoolReader) statePath() string {
	if s.opts.stateFile != "" {
		return s.opts.stateFile
	}
	return s.opts.cowrie + ".sessionizer-state"
}

// restoreState reopens the checkpointed file, which may have been rotated to a
// sibling name, so that ingestAppended continues from the saved offset.
func (s *spoolReader) restoreState() error {
	data, err := os.ReadFile(s.statePath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read sessionizer state: %w", err)
	}
	var state cowrieState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("decode sessionizer state %q: %w", s.statePath(), err)
	}
	if state.Version != stateVersion {
		return fmt.Errorf("%q is not a sessionizer state file; refusing to overwrite it", s.statePath())
	}

	candidates, err := s.checkpointCandidates(state.TargetDir)
	if err != nil {
		return err
	}
	for _, path := range candidates {
		f, info, ok := openCheckpointed(path, state)
		if !ok {
			continue
		}
		s.cowrieHandle, s.cowrieFile, s.cowrieOffset = f, info, state.Offset
		s.saved = fileCheckpoint{id: fileID{dev: state.Dev, ino: state.Ino}, offset: state.Offset}
		break
	}
	s.sessionizer.Restore(state.Sessionizer)
	return nil
}

// checkpointCandidates lists where the checkpointed file may now be: the configured
// path, then the files beside it and beside its symlink target, past and present.
func (s *spoolReader) checkpointCandidates(savedTargetDir string) ([]string, error) {
	candidates := []string{s.opts.cowrie}
	dirs := []string{filepath.Dir(s.opts.cowrie), s.targetDir(), savedTargetDir}
	for i, dir := range dirs {
		if dir == "" || slices.Contains(dirs[:i], dir) {
			continue
		}
		entries, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("list Cowrie log directory: %w", err)
		}
		for _, entry := range entries {
			if entry.Type().IsRegular() {
				candidates = append(candidates, filepath.Join(dir, entry.Name()))
			}
		}
	}
	return candidates, nil
}

// targetDir is the directory of the file the Cowrie path resolves to, if it resolves.
func (s *spoolReader) targetDir() string {
	target, err := filepath.EvalSymlinks(s.opts.cowrie)
	if err != nil {
		return ""
	}
	return filepath.Dir(target)
}

// openCheckpointed opens path only if it is still the file the checkpoint describes.
func openCheckpointed(path string, state cowrieState) (*os.File, fs.FileInfo, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, false
	}
	info, err := f.Stat()
	if err == nil && info.Size() >= state.Offset {
		id, ok := fileIdentity(info)
		if ok && id == (fileID{dev: state.Dev, ino: state.Ino}) {
			n, hash, err := fileHeadFingerprint(f, state.Offset)
			if err == nil && n == state.HeadLen && hex.EncodeToString(hash[:]) == state.HeadHash {
				return f, info, true
			}
		}
	}
	_ = f.Close()
	return nil, nil, false
}

// saveState atomically checkpoints the offset and open sessions if the offset moved.
func (s *spoolReader) saveState() error {
	if s.cowrieHandle == nil {
		return nil
	}
	id, ok := fileIdentity(s.cowrieFile)
	if !ok {
		return nil
	}
	current := fileCheckpoint{id: id, offset: s.cowrieOffset}
	if current == s.saved {
		return nil
	}
	headLen, headHash, err := fileHeadFingerprint(s.cowrieHandle, s.cowrieOffset)
	if err != nil {
		return fmt.Errorf("fingerprint Cowrie log: %w", err)
	}
	data, err := json.Marshal(cowrieState{
		Version:     stateVersion,
		Dev:         id.dev,
		Ino:         id.ino,
		Offset:      s.cowrieOffset,
		TargetDir:   s.targetDir(),
		HeadLen:     headLen,
		HeadHash:    hex.EncodeToString(headHash[:]),
		Sessionizer: s.sessionizer.Snapshot(),
	})
	if err != nil {
		return fmt.Errorf("encode sessionizer state: %w", err)
	}
	if err := writeFileAtomic(s.statePath(), data); err != nil {
		return fmt.Errorf("write sessionizer state: %w", err)
	}
	s.saved = current
	return nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
