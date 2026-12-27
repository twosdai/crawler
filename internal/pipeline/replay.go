package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

var urlInTextRe = regexp.MustCompile(`https?://[^\s"'<>|;]+`)

// CredentialAttempt records a single authentication attempt during a session.
type CredentialAttempt struct {
	Timestamp time.Time `json:"timestamp"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Success   bool      `json:"success"`
}

// DroppedFile records a payload downloaded or uploaded during a session.
type DroppedFile struct {
	Timestamp time.Time `json:"timestamp"`
	Filename  string    `json:"filename,omitempty"`
	Outfile   string    `json:"outfile,omitempty"`
	URL       string    `json:"url,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
}

// TimelineEvent is a single ordered step in a deterministic attack replay.
type TimelineEvent struct {
	Sequence  int               `json:"sequence"`
	Timestamp time.Time         `json:"timestamp"`
	Kind      string            `json:"kind"`
	Detail    string            `json:"detail"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// ReplayTimeline is the deterministic, ordered reconstruction of an attack session.
type ReplayTimeline struct {
	SessionID    string              `json:"session_id"`
	SensorID     string              `json:"sensor_id,omitempty"`
	SrcIP        string              `json:"src_ip,omitempty"`
	SrcPort      int                 `json:"src_port,omitempty"`
	DstPort      int                 `json:"dst_port,omitempty"`
	Protocol     string              `json:"protocol,omitempty"`
	StartTime    time.Time           `json:"start_time,omitempty"`
	EndTime      time.Time           `json:"end_time,omitempty"`
	DurationSec  float64             `json:"duration_sec,omitempty"`
	Credentials  []CredentialAttempt `json:"credentials,omitempty"`
	Commands     []string            `json:"commands,omitempty"`
	URLs         []string            `json:"urls,omitempty"`
	DroppedFiles []DroppedFile       `json:"dropped_files,omitempty"`
	Events       []TimelineEvent     `json:"events"`
	Transcript   string              `json:"transcript,omitempty"`
}

// CowrieReplayer builds deterministic ReplayTimelines from Cowrie logs and TTY recordings.
type CowrieReplayer struct{}

// BuildTimeline merges Cowrie JSON events and optional TTY frames into an ordered ReplayTimeline.
func (CowrieReplayer) BuildTimeline(events []CowrieEvent, ttyFrames []TTYFrame) (ReplayTimeline, error) {
	tl := ReplayTimeline{
		Events: make([]TimelineEvent, 0, len(events)+len(ttyFrames)),
	}

	urlSeen := make(map[string]struct{})
	addURL := func(u string) {
		u = strings.TrimRight(strings.TrimSpace(u), ".,);'\"")
		if u == "" {
			return
		}
		if _, ok := urlSeen[u]; !ok {
			urlSeen[u] = struct{}{}
			tl.URLs = append(tl.URLs, u)
		}
	}

	for _, ev := range events {
		if tl.SessionID == "" && ev.Session != "" {
			tl.SessionID = ev.Session
		}
		if tl.SensorID == "" && ev.Sensor != "" {
			tl.SensorID = ev.Sensor
		}
		if tl.SrcIP == "" && ev.SrcIP != "" {
			tl.SrcIP = ev.SrcIP
		}
		if tl.SrcPort == 0 && ev.SrcPort != 0 {
			tl.SrcPort = ev.SrcPort
		}
		if tl.DstPort == 0 && ev.DstPort != 0 {
			tl.DstPort = ev.DstPort
		}
		if tl.Protocol == "" && ev.Protocol != "" {
			tl.Protocol = ev.Protocol
		}
		if !ev.Timestamp.IsZero() {
			if tl.StartTime.IsZero() || ev.Timestamp.Before(tl.StartTime) {
				tl.StartTime = ev.Timestamp
			}
			if tl.EndTime.IsZero() || ev.Timestamp.After(tl.EndTime) {
				tl.EndTime = ev.Timestamp
			}
		}

		switch ev.EventID {
		case EventSessionConnect:
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "connect",
				Detail:    fmt.Sprintf("%s:%d -> port %d (%s)", ev.SrcIP, ev.SrcPort, ev.DstPort, ev.Protocol),
			})
		case EventLoginFailed:
			tl.Credentials = append(tl.Credentials, CredentialAttempt{
				Timestamp: ev.Timestamp,
				Username:  ev.Username,
				Password:  ev.Password,
				Success:   false,
			})
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "login_failed",
				Detail:    fmt.Sprintf("user=%s", ev.Username),
				Metadata:  map[string]string{"username": ev.Username, "password": ev.Password},
			})
		case EventLoginSuccess:
			tl.Credentials = append(tl.Credentials, CredentialAttempt{
				Timestamp: ev.Timestamp,
				Username:  ev.Username,
				Password:  ev.Password,
				Success:   true,
			})
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "login_success",
				Detail:    fmt.Sprintf("user=%s", ev.Username),
				Metadata:  map[string]string{"username": ev.Username, "password": ev.Password},
			})
		case EventCommandInput:
			cmd := strings.TrimSpace(ev.Input)
			if cmd != "" {
				tl.Commands = append(tl.Commands, cmd)
				for _, match := range urlInTextRe.FindAllString(cmd, -1) {
					addURL(match)
				}
			}
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "command",
				Detail:    cmd,
			})
		case EventCommandFailed:
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "command_failed",
				Detail:    strings.TrimSpace(ev.Input),
			})
		case EventSessionFileDownload, EventSessionFileUpload:
			kind := "file_download"
			if ev.EventID == EventSessionFileUpload {
				kind = "file_upload"
			}
			addURL(ev.URL)
			tl.DroppedFiles = append(tl.DroppedFiles, DroppedFile{
				Timestamp: ev.Timestamp,
				Filename:  ev.Filename,
				Outfile:   ev.Outfile,
				URL:       ev.URL,
				SHA256:    ev.SHASum,
			})
			meta := map[string]string{}
			if ev.SHASum != "" {
				meta["sha256"] = ev.SHASum
			}
			if ev.URL != "" {
				meta["url"] = ev.URL
			}
			if ev.Outfile != "" {
				meta["outfile"] = ev.Outfile
			}
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      kind,
				Detail:    firstNonEmpty(ev.URL, ev.Filename, ev.Outfile, ev.SHASum),
				Metadata:  meta,
			})
		case EventSessionClosed:
			if ev.Duration > 0 {
				tl.DurationSec = ev.Duration
			}
			tl.Events = append(tl.Events, TimelineEvent{
				Timestamp: ev.Timestamp,
				Kind:      "session_closed",
				Detail:    ev.Message,
			})
		default:
			if ev.EventID != "" {
				tl.Events = append(tl.Events, TimelineEvent{
					Timestamp: ev.Timestamp,
					Kind:      ev.EventID,
					Detail:    ev.Message,
				})
			}
		}
	}

	for _, f := range ttyFrames {
		if f.Op != TTYOpWrite || len(f.Data) == 0 {
			continue
		}
		kind := "tty_output"
		if f.Dir == TTYDirInput {
			kind = "tty_input"
		}
		tl.Events = append(tl.Events, TimelineEvent{
			Timestamp: f.Timestamp,
			Kind:      kind,
			Detail:    string(f.Data),
		})
	}

	sort.SliceStable(tl.Events, func(i, j int) bool {
		return tl.Events[i].Timestamp.Before(tl.Events[j].Timestamp)
	})
	for i := range tl.Events {
		tl.Events[i].Sequence = i + 1
	}

	if tl.DurationSec == 0 && !tl.StartTime.IsZero() && !tl.EndTime.IsZero() {
		tl.DurationSec = tl.EndTime.Sub(tl.StartTime).Seconds()
	}

	if len(ttyFrames) > 0 {
		tl.Transcript = BuildTranscript(ttyFrames)
	} else if len(tl.Commands) > 0 {
		var b strings.Builder
		for _, cmd := range tl.Commands {
			b.WriteString("$ ")
			b.WriteString(cmd)
			b.WriteByte('\n')
		}
		tl.Transcript = b.String()
	}

	return tl, nil
}

// Replay implements the Replayer interface for a command list, returning JSON-encoded ReplayTimeline.
func (r CowrieReplayer) Replay(ctx context.Context, commands []string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	events := make([]CowrieEvent, 0, len(commands))
	base := time.Unix(0, 0).UTC()
	for i, cmd := range commands {
		events = append(events, CowrieEvent{
			EventID:   EventCommandInput,
			Timestamp: base.Add(time.Duration(i) * time.Second),
			Input:     cmd,
		})
	}
	tl, err := r.BuildTimeline(events, nil)
	if err != nil {
		return nil, err
	}
	return json.Marshal(tl)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
