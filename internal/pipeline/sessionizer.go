package pipeline

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"
)

// JobTrigger describes why an analysis job was emitted by the Sessionizer.
type JobTrigger string

const (
	TriggerSessionClosed  JobTrigger = "session_closed"
	TriggerPayloadArrived JobTrigger = "payload_arrived"
	TriggerIdleTimeout    JobTrigger = "idle_timeout"
)

// AnalysisJob is the unit of work queued from the Sessionizer to the Worker Orchestrator.
type AnalysisJob struct {
	JobID       string        `json:"job_id"`
	SessionID   string        `json:"session_id"`
	SensorID    string        `json:"sensor_id,omitempty"`
	Region      string        `json:"region,omitempty"`
	Trigger     JobTrigger    `json:"trigger"`
	EnqueuedAt  time.Time     `json:"enqueued_at"`
	Events      []CowrieEvent `json:"events"`
	PayloadSHAs []string      `json:"payload_shas,omitempty"`
	TTYLogPath  string        `json:"ttylog_path,omitempty"`
}

// JobQueue decouples sessionization from worker execution.
type JobQueue interface {
	Enqueue(ctx context.Context, job AnalysisJob) error
	Dequeue(ctx context.Context) (AnalysisJob, error)
}

// MemoryJobQueue is a thread-safe in-memory FIFO JobQueue backed by a buffered channel.
type MemoryJobQueue struct {
	ch chan AnalysisJob
}

// NewMemoryJobQueue creates an in-memory JobQueue with the given capacity.
func NewMemoryJobQueue(capacity int) *MemoryJobQueue {
	if capacity <= 0 {
		capacity = 64
	}
	return &MemoryJobQueue{ch: make(chan AnalysisJob, capacity)}
}

// Enqueue adds a job to the queue or returns ctx.Err() if cancelled.
func (q *MemoryJobQueue) Enqueue(ctx context.Context, job AnalysisJob) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case q.ch <- job:
		return nil
	}
}

// Dequeue waits for and removes the next job from the queue.
func (q *MemoryJobQueue) Dequeue(ctx context.Context) (AnalysisJob, error) {
	select {
	case <-ctx.Done():
		return AnalysisJob{}, ctx.Err()
	case job := <-q.ch:
		return job, nil
	}
}

// Len returns the number of jobs currently buffered in the queue.
func (q *MemoryJobQueue) Len() int {
	return len(q.ch)
}

// SessionizerConfig controls when the Sessionizer emits AnalysisJobs.
type SessionizerConfig struct {
	Region string
	// EmitOnPayload emits an early job as soon as a new payload SHA-256 is seen in a session.
	EmitOnPayload bool
}

type sessionState struct {
	sessionID  string
	sensorID   string
	events     []CowrieEvent
	payloads   map[string]struct{}
	payloadSeq []string
	ttyLogPath string
	lastSeen   time.Time
}

// Sessionizer groups streaming Cowrie events by session and enqueues AnalysisJobs.
type Sessionizer struct {
	mu       sync.Mutex
	cfg      SessionizerConfig
	queue    JobQueue
	sessions map[string]*sessionState
	seq      uint64
	now      func() time.Time
}

// NewSessionizer creates a Sessionizer that writes completed jobs to queue.
func NewSessionizer(queue JobQueue, cfg SessionizerConfig) (*Sessionizer, error) {
	if queue == nil {
		return nil, errors.New("job queue must not be nil")
	}
	return &Sessionizer{
		cfg:      cfg,
		queue:    queue,
		sessions: make(map[string]*sessionState),
		now:      func() time.Time { return time.Now().UTC() },
	}, nil
}

// IngestEvent records a single CowrieEvent and returns an AnalysisJob if the event triggered emission.
func (s *Sessionizer) IngestEvent(ctx context.Context, ev CowrieEvent) (*AnalysisJob, error) {
	if ev.Session == "" {
		return nil, nil
	}

	s.mu.Lock()
	st, ok := s.sessions[ev.Session]
	if !ok {
		st = &sessionState{
			sessionID: ev.Session,
			payloads:  make(map[string]struct{}),
		}
		s.sessions[ev.Session] = st
	}
	if st.sensorID == "" && ev.Sensor != "" {
		st.sensorID = ev.Sensor
	}
	if ev.TTYLog != "" {
		st.ttyLogPath = ev.TTYLog
	}
	st.events = append(st.events, ev)
	seenTime := ev.Timestamp
	if seenTime.IsZero() {
		seenTime = s.now()
	}
	if seenTime.After(st.lastSeen) {
		st.lastSeen = seenTime
	}

	newPayload := false
	if (ev.EventID == EventSessionFileDownload || ev.EventID == EventSessionFileUpload) && ev.SHASum != "" {
		if _, exists := st.payloads[ev.SHASum]; !exists {
			st.payloads[ev.SHASum] = struct{}{}
			st.payloadSeq = append(st.payloadSeq, ev.SHASum)
			newPayload = true
		}
	}

	var job *AnalysisJob
	switch {
	case ev.EventID == EventSessionClosed:
		j := s.buildJobLocked(st, TriggerSessionClosed)
		delete(s.sessions, ev.Session)
		job = &j
	case newPayload && s.cfg.EmitOnPayload:
		j := s.buildJobLocked(st, TriggerPayloadArrived)
		job = &j
	}
	s.mu.Unlock()

	if job != nil {
		if err := s.queue.Enqueue(ctx, *job); err != nil {
			return nil, fmt.Errorf("enqueue job %s: %w", job.JobID, err)
		}
	}
	return job, nil
}

// IngestJSONL parses and ingests a Cowrie JSONL stream, returning all emitted jobs.
func (s *Sessionizer) IngestJSONL(ctx context.Context, r io.Reader) ([]AnalysisJob, error) {
	events, err := ParseCowrieJSONL(r)
	if err != nil {
		return nil, err
	}
	var jobs []AnalysisJob
	for _, ev := range events {
		job, err := s.IngestEvent(ctx, ev)
		if err != nil {
			return jobs, err
		}
		if job != nil {
			jobs = append(jobs, *job)
		}
	}
	return jobs, nil
}

// FlushIdle emits and removes any active sessions idle longer than maxIdle relative to refTime.
func (s *Sessionizer) FlushIdle(ctx context.Context, refTime time.Time, maxIdle time.Duration) ([]AnalysisJob, error) {
	s.mu.Lock()
	var expired []string
	for id, st := range s.sessions {
		if refTime.Sub(st.lastSeen) >= maxIdle {
			expired = append(expired, id)
		}
	}
	sort.Strings(expired)

	pending := make([]AnalysisJob, 0, len(expired))
	for _, id := range expired {
		st := s.sessions[id]
		pending = append(pending, s.buildJobLocked(st, TriggerIdleTimeout))
		delete(s.sessions, id)
	}
	s.mu.Unlock()

	var emitted []AnalysisJob
	for _, job := range pending {
		if err := s.queue.Enqueue(ctx, job); err != nil {
			return emitted, fmt.Errorf("enqueue idle job %s: %w", job.JobID, err)
		}
		emitted = append(emitted, job)
	}
	return emitted, nil
}

// ActiveSessions returns the number of currently open sessions buffered in memory.
func (s *Sessionizer) ActiveSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

// SessionizerState is the serializable form of a Sessionizer's open sessions.
type SessionizerState struct {
	Seq      uint64        `json:"seq"`
	Sessions []OpenSession `json:"sessions,omitempty"`
}

// OpenSession is one session that has not yet been closed.
type OpenSession struct {
	SessionID   string        `json:"session_id"`
	SensorID    string        `json:"sensor_id,omitempty"`
	Events      []CowrieEvent `json:"events"`
	PayloadSHAs []string      `json:"payload_shas,omitempty"`
	TTYLogPath  string        `json:"ttylog_path,omitempty"`
	LastSeen    time.Time     `json:"last_seen"`
}

// Snapshot copies the job sequence and open sessions so they can be persisted.
func (s *Sessionizer) Snapshot() SessionizerState {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := SessionizerState{Seq: s.seq}
	for _, st := range s.sessions {
		state.Sessions = append(state.Sessions, OpenSession{
			SessionID:   st.sessionID,
			SensorID:    st.sensorID,
			Events:      append([]CowrieEvent(nil), st.events...),
			PayloadSHAs: append([]string(nil), st.payloadSeq...),
			TTYLogPath:  st.ttyLogPath,
			LastSeen:    st.lastSeen,
		})
	}
	sort.Slice(state.Sessions, func(i, j int) bool { return state.Sessions[i].SessionID < state.Sessions[j].SessionID })
	return state
}

// Restore replaces the job sequence and open sessions with a previous Snapshot.
func (s *Sessionizer) Restore(state SessionizerState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq = state.Seq
	s.sessions = make(map[string]*sessionState, len(state.Sessions))
	for _, open := range state.Sessions {
		st := &sessionState{
			sessionID:  open.SessionID,
			sensorID:   open.SensorID,
			events:     append([]CowrieEvent(nil), open.Events...),
			payloads:   make(map[string]struct{}, len(open.PayloadSHAs)),
			payloadSeq: append([]string(nil), open.PayloadSHAs...),
			ttyLogPath: open.TTYLogPath,
			lastSeen:   open.LastSeen,
		}
		for _, sha := range open.PayloadSHAs {
			st.payloads[sha] = struct{}{}
		}
		s.sessions[open.SessionID] = st
	}
}

func (s *Sessionizer) buildJobLocked(st *sessionState, trigger JobTrigger) AnalysisJob {
	s.seq++
	eventsCopy := make([]CowrieEvent, len(st.events))
	copy(eventsCopy, st.events)
	shasCopy := make([]string, len(st.payloadSeq))
	copy(shasCopy, st.payloadSeq)
	region := s.cfg.Region
	if region == "" {
		for _, event := range eventsCopy {
			if event.Region != "" {
				region = event.Region
				break
			}
		}
	}
	return AnalysisJob{
		JobID:       fmt.Sprintf("job-%06d-%s", s.seq, st.sessionID),
		SessionID:   st.sessionID,
		SensorID:    st.sensorID,
		Region:      region,
		Trigger:     trigger,
		EnqueuedAt:  s.now(),
		Events:      eventsCopy,
		PayloadSHAs: shasCopy,
		TTYLogPath:  st.ttyLogPath,
	}
}
