package storage

import (
	"encoding/json"
	"testing"
)

func TestMarshalJSONB(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  string
	}{
		{name: "empty IOCs", value: []IOC{}, want: `[]`},
		{name: "IOC value", value: []IOC{{Type: "url", Value: "http://example.test/a\x00b"}}, want: `[{"type":"url","value":"http://example.test/a�b"}]`},
		{
			name:  "raw payload keys and values preserve literal escapes",
			value: json.RawMessage(`{"key\u0000":["\u0000\u0000","\\u0000","\\\u0000","\n"]}`),
			want:  `{"key�":["��","\\u0000","\\�","\n"]}`,
		},
		{name: "invalid raw JSON", value: json.RawMessage(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := MarshalJSONB(tc.value)
			if tc.want == "" {
				if err == nil {
					t.Fatal("expected invalid JSON error")
				}
				return
			}
			if err != nil || string(data) != tc.want {
				t.Fatalf("MarshalJSONB = %s, %v; want %s", data, err, tc.want)
			}
		})
	}
}
