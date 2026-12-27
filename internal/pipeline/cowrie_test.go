package pipeline

import (
	"strings"
	"testing"
)

func TestParseCowrieJSONLMessage(t *testing.T) {
	for _, tc := range []struct {
		name, field, want string
		wantError         bool
	}{
		{name: "string", field: `,"message":"one line"`, want: "one line"},
		{name: "string array", field: `,"message":["first","second"]`, want: "first\nsecond"},
		{name: "empty array", field: `,"message":[]`},
		{name: "null", field: `,"message":null`},
		{name: "missing"},
		{name: "mixed array", field: `,"message":["first",42]`, wantError: true},
		{name: "object", field: `,"message":{}`, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := `{"eventid":"cowrie.log.closed","session":"test"` + tc.field + "}"
			events, err := ParseCowrieJSONL(strings.NewReader(line))
			if tc.wantError {
				if err == nil {
					t.Fatal("expected malformed message error")
				}
				return
			}
			if err != nil || len(events) != 1 || events[0].Message != tc.want {
				t.Fatalf("ParseCowrieJSONL = %+v, %v; want one event with message %q", events, err, tc.want)
			}
		})
	}
}

func TestParseCowrieJSONLDuration(t *testing.T) {
	for _, tc := range []struct {
		name, field string
		want        float64
		wantError   bool
	}{
		{name: "SSH string duration", field: `,"duration":"0.2"`, want: 0.2},
		{name: "Telnet numeric duration", field: `,"duration":50.209`, want: 50.209},
		{name: "empty duration", field: `,"duration":""`},
		{name: "null duration", field: `,"duration":null`},
		{name: "missing duration"},
		{name: "invalid duration", field: `,"duration":"no"`, wantError: true},
		{name: "non-finite duration", field: `,"duration":"NaN"`, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := `{"eventid":"cowrie.session.closed","session":"test"` + tc.field + "}"
			events, err := ParseCowrieJSONL(strings.NewReader(line))
			if tc.wantError {
				if err == nil {
					t.Fatal("expected malformed duration error")
				}
				return
			}
			if err != nil || len(events) != 1 || events[0].Duration != tc.want {
				t.Fatalf("ParseCowrieJSONL = %+v, %v; want one event with duration %v", events, err, tc.want)
			}
		})
	}
}
