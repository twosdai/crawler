package pipeline

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	EventSessionConnect      = "cowrie.session.connect"
	EventLoginFailed         = "cowrie.login.failed"
	EventLoginSuccess        = "cowrie.login.success"
	EventCommandInput        = "cowrie.command.input"
	EventCommandFailed       = "cowrie.command.failed"
	EventSessionFileDownload = "cowrie.session.file_download"
	EventSessionFileUpload   = "cowrie.session.file_upload"
	EventLogClosed           = "cowrie.log.closed"
	EventSessionClosed       = "cowrie.session.closed"
)

// CowrieEvent represents a single structured JSON log line emitted by Cowrie.
type CowrieEvent struct {
	EventID   string    `json:"eventid"`
	Session   string    `json:"session"`
	Timestamp time.Time `json:"timestamp"`
	Sensor    string    `json:"sensor,omitempty"`
	Region    string    `json:"region,omitempty"`
	SrcIP     string    `json:"src_ip,omitempty"`
	SrcPort   int       `json:"src_port,omitempty"`
	DstIP     string    `json:"dst_ip,omitempty"`
	DstPort   int       `json:"dst_port,omitempty"`
	Protocol  string    `json:"protocol,omitempty"`
	Username  string    `json:"username,omitempty"`
	Password  string    `json:"password,omitempty"`
	Input     string    `json:"input,omitempty"`
	URL       string    `json:"url,omitempty"`
	Outfile   string    `json:"outfile,omitempty"`
	Filename  string    `json:"filename,omitempty"`
	SHASum    string    `json:"shasum,omitempty"`
	TTYLog    string    `json:"ttylog,omitempty"`
	Duration  float64   `json:"duration,omitempty"`
	Message   string    `json:"message,omitempty"`
}

// rawCowrieEvent allows flexible timestamp parsing across Cowrie ISO-8601 variants.
type rawCowrieEvent struct {
	EventID   string      `json:"eventid"`
	Session   string      `json:"session"`
	Timestamp string      `json:"timestamp"`
	Sensor    string      `json:"sensor,omitempty"`
	Region    string      `json:"region,omitempty"`
	SrcIP     string      `json:"src_ip,omitempty"`
	SrcPort   int         `json:"src_port,omitempty"`
	DstIP     string      `json:"dst_ip,omitempty"`
	DstPort   int         `json:"dst_port,omitempty"`
	Protocol  string      `json:"protocol,omitempty"`
	Username  string      `json:"username,omitempty"`
	Password  string      `json:"password,omitempty"`
	Input     string      `json:"input,omitempty"`
	URL       string      `json:"url,omitempty"`
	Outfile   string      `json:"outfile,omitempty"`
	Filename  string      `json:"filename,omitempty"`
	SHASum    string      `json:"shasum,omitempty"`
	TTYLog    string      `json:"ttylog,omitempty"`
	Duration  flexFloat64 `json:"duration,omitempty"`
	Message   flexMessage `json:"message,omitempty"`
}

type flexMessage string

func (m *flexMessage) UnmarshalJSON(data []byte) error {
	var message string
	if len(data) > 0 && data[0] == '[' {
		var lines []string
		if err := json.Unmarshal(data, &lines); err != nil {
			return fmt.Errorf("invalid cowrie message array: %w", err)
		}
		message = strings.Join(lines, "\n")
	} else if err := json.Unmarshal(data, &message); err != nil {
		return fmt.Errorf("invalid cowrie message: %w", err)
	}
	*m = flexMessage(message)
	return nil
}

type flexFloat64 float64

func (f *flexFloat64) UnmarshalJSON(data []byte) error {
	var value float64
	if len(data) > 0 && data[0] == '"' {
		var text string
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
		if text = strings.TrimSpace(text); text != "" {
			var err error
			value, err = strconv.ParseFloat(text, 64)
			if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
				return fmt.Errorf("invalid numeric duration")
			}
		}
	} else if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	*f = flexFloat64(value)
	return nil
}

var cowrieTimeLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999Z07:00",
	"2006-01-02T15:04:05.999999",
	"2006-01-02 15:04:05.999999",
}

func parseCowrieTimestamp(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	for _, layout := range cowrieTimeLayouts {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported cowrie timestamp %q", raw)
}

// ParseCowrieJSONL parses newline-delimited Cowrie JSON events from r.
func ParseCowrieJSONL(r io.Reader) ([]CowrieEvent, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var events []CowrieEvent
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var raw rawCowrieEvent
		if err := json.Unmarshal([]byte(line), &raw); err != nil {
			return nil, fmt.Errorf("cowrie jsonl line %d: %w", lineNum, err)
		}
		ts, err := parseCowrieTimestamp(raw.Timestamp)
		if err != nil {
			return nil, fmt.Errorf("cowrie jsonl line %d: %w", lineNum, err)
		}
		events = append(events, CowrieEvent{
			EventID:   raw.EventID,
			Session:   raw.Session,
			Timestamp: ts,
			Sensor:    raw.Sensor,
			Region:    raw.Region,
			SrcIP:     raw.SrcIP,
			SrcPort:   raw.SrcPort,
			DstIP:     raw.DstIP,
			DstPort:   raw.DstPort,
			Protocol:  raw.Protocol,
			Username:  raw.Username,
			Password:  raw.Password,
			Input:     raw.Input,
			URL:       raw.URL,
			Outfile:   raw.Outfile,
			Filename:  raw.Filename,
			SHASum:    strings.ToLower(strings.TrimSpace(raw.SHASum)),
			TTYLog:    raw.TTYLog,
			Duration:  float64(raw.Duration),
			Message:   string(raw.Message),
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan cowrie jsonl: %w", err)
	}
	return events, nil
}
