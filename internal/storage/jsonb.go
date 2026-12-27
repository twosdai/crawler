package storage

import (
	"bytes"
	"encoding/json"
)

// MarshalJSONB replaces NUL with U+FFFD because PostgreSQL JSONB cannot represent it.
func MarshalJSONB(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil || !bytes.Contains(data, []byte(`\u0000`)) {
		return data, err
	}

	out := data[:0]
	start := 0
	for i := 0; i+1 < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		if bytes.HasPrefix(data[i:], []byte(`\u0000`)) {
			out = append(out, data[start:i]...)
			out = append(out, "\uFFFD"...)
			i += len(`\u0000`) - 1
			start = i + 1
		} else {
			i++ // Skip escaped backslashes as well as the other escape codes.
		}
	}
	return append(out, data[start:]...), nil
}
