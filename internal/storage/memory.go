package storage

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"
)

const topLimit = 10

type MemoryData struct {
	Attacks   []Attack
	Timelines map[string][]TimelineEvent
	Analyses  map[string]AttackAnalysis
	Payloads  []PayloadDetail
}

type MemoryStore struct {
	mu   sync.RWMutex
	data MemoryData
}

func NewMemoryStore(data MemoryData) *MemoryStore {
	m := &MemoryStore{data: MemoryData{
		Attacks:   cloneAttacks(data.Attacks),
		Timelines: make(map[string][]TimelineEvent, len(data.Timelines)),
		Analyses:  make(map[string]AttackAnalysis, len(data.Analyses)),
		Payloads:  make([]PayloadDetail, len(data.Payloads)),
	}}
	slices.SortFunc(m.data.Attacks, compareAttacks)
	for id, events := range data.Timelines {
		events = append([]TimelineEvent{}, events...)
		slices.SortFunc(events, compareTimelineEvents)
		m.data.Timelines[id] = events
	}
	for id, analysis := range data.Analyses {
		analysis.AttackID = id
		analysis.Payloads = []Payload{}
		m.data.Analyses[id] = cloneAnalysis(analysis)
	}
	for i, payload := range data.Payloads {
		m.data.Payloads[i] = clonePayload(payload)
		slices.SortFunc(m.data.Payloads[i].Attacks, compareAttacks)
	}
	slices.SortFunc(m.data.Payloads, func(a, b PayloadDetail) int { return cmp.Compare(a.SHA256, b.SHA256) })
	return m
}

func compareTimelineEvents(a, b TimelineEvent) int {
	if order := a.OccurredAt.Compare(b.OccurredAt); order != 0 {
		return order
	}
	return cmp.Compare(a.Sequence, b.Sequence)
}

var _ Writer = (*MemoryStore)(nil)

func (m *MemoryStore) SaveAttackReport(ctx context.Context, report AttackReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	a := cloneAttack(report.Attack)
	index := slices.IndexFunc(m.data.Attacks, func(other Attack) bool { return other.ID == a.ID })
	if index < 0 {
		m.data.Attacks = append(m.data.Attacks, a)
	} else {
		if !m.data.Attacks[index].StartedAt.Equal(a.StartedAt) {
			return fmt.Errorf("attack %q already has a different start time", a.ID)
		}
		m.data.Attacks[index] = a
	}
	slices.SortFunc(m.data.Attacks, compareAttacks)
	events := slices.Clone(report.Timeline)
	slices.SortFunc(events, compareTimelineEvents)
	m.data.Timelines[a.ID] = events
	if report.Analysis == nil {
		delete(m.data.Analyses, a.ID)
	} else {
		analysis := cloneAnalysis(*report.Analysis)
		analysis.AttackID = a.ID
		analysis.Payloads = []Payload{}
		m.data.Analyses[a.ID] = analysis
	}
	for i := range m.data.Payloads {
		p := &m.data.Payloads[i]
		p.Attacks = slices.DeleteFunc(p.Attacks, func(other Attack) bool { return other.ID == a.ID })
	}
	for _, payload := range report.Payloads {
		index := slices.IndexFunc(m.data.Payloads, func(p PayloadDetail) bool { return p.SHA256 == payload.SHA256 })
		payload.Attacks = []Attack{a}
		if index < 0 {
			m.data.Payloads = append(m.data.Payloads, clonePayload(payload))
			continue
		}
		if payload.isHashOnly() {
			payload = m.data.Payloads[index]
			payload.Attacks = []Attack{a}
		}
		for _, other := range m.data.Payloads[index].Attacks {
			if other.ID != a.ID {
				payload.Attacks = append(payload.Attacks, other)
			}
		}
		slices.SortFunc(payload.Attacks, compareAttacks)
		m.data.Payloads[index] = clonePayload(payload)
	}
	slices.SortFunc(m.data.Payloads, func(a, b PayloadDetail) int { return cmp.Compare(a.SHA256, b.SHA256) })
	return nil
}

func cloneAttack(a Attack) Attack {
	a.MITRETechniques = append([]string{}, a.MITRETechniques...)
	if a.EndedAt != nil {
		endedAt := *a.EndedAt
		a.EndedAt = &endedAt
	}
	return a
}

func cloneAttacks(attacks []Attack) []Attack {
	result := make([]Attack, len(attacks))
	for i, attack := range attacks {
		result[i] = cloneAttack(attack)
	}
	return result
}

func cloneAnalysis(a AttackAnalysis) AttackAnalysis {
	a.MITRETechniques = append([]string{}, a.MITRETechniques...)
	a.IOCs = append([]IOC{}, a.IOCs...)
	a.YARARules = append([]string{}, a.YARARules...)
	a.SigmaRules = append([]string{}, a.SigmaRules...)
	a.Payloads = append([]Payload{}, a.Payloads...)
	return a
}

func clonePayload(p PayloadDetail) PayloadDetail {
	p.YARAHits = append([]string{}, p.YARAHits...)
	p.Attacks = cloneAttacks(p.Attacks)
	return p
}

func compareAttacks(a, b Attack) int {
	if order := b.StartedAt.Compare(a.StartedAt); order != 0 {
		return order
	}
	return cmp.Compare(a.ID, b.ID)
}

func inRange(value, from, to time.Time) bool {
	return (from.IsZero() || !value.Before(from)) && (to.IsZero() || value.Before(to))
}

func (p PayloadDetail) observedIn(id string) bool {
	return slices.ContainsFunc(p.Attacks, func(a Attack) bool { return a.ID == id })
}

func limitAttacks(limit int) int {
	if limit <= 0 {
		return 50
	}
	return min(limit, 500)
}

func (m *MemoryStore) ListAttacks(ctx context.Context, f AttackFilter) ([]Attack, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var payload *PayloadDetail
	if f.PayloadSHA256 != "" {
		for i := range m.data.Payloads {
			if m.data.Payloads[i].SHA256 == f.PayloadSHA256 {
				payload = &m.data.Payloads[i]
				break
			}
		}
		if payload == nil {
			return []Attack{}, 0, nil
		}
	}
	limit, offset := limitAttacks(f.Limit), max(f.Offset, 0)
	out := make([]Attack, 0, limit)
	total := 0
	for _, a := range m.data.Attacks {
		if !inRange(a.StartedAt, f.From, f.To) ||
			f.Sensor != "" && f.Sensor != a.Sensor ||
			f.Region != "" && f.Region != a.Region ||
			f.Protocol != "" && f.Protocol != a.Protocol ||
			f.SourceIP != "" && f.SourceIP != a.SourceIP ||
			f.ASN != 0 && f.ASN != a.ASN ||
			f.MITRE != "" && !slices.Contains(a.MITRETechniques, f.MITRE) ||
			payload != nil && !payload.observedIn(a.ID) {
			continue
		}
		if total >= offset && len(out) < limit {
			out = append(out, cloneAttack(a))
		}
		total++
	}
	return out, total, nil
}

func (m *MemoryStore) GetAttack(ctx context.Context, id string) (*Attack, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.getAttack(id)
}

func (m *MemoryStore) getAttack(id string) (*Attack, error) {
	for _, a := range m.data.Attacks {
		if a.ID == id {
			a = cloneAttack(a)
			return &a, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetAttackTimeline(ctx context.Context, id string) ([]TimelineEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if _, err := m.getAttack(id); err != nil {
		return nil, err
	}
	return append([]TimelineEvent{}, m.data.Timelines[id]...), nil
}

func (m *MemoryStore) GetAttackAnalysis(ctx context.Context, id string) (*AttackAnalysis, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.data.Analyses[id]
	if !ok {
		return nil, ErrNotFound
	}
	a = cloneAnalysis(a)
	for _, p := range m.data.Payloads {
		if p.observedIn(id) {
			a.Payloads = append(a.Payloads, p.Payload)
		}
	}
	return &a, nil
}

func (m *MemoryStore) GetPayload(ctx context.Context, sha string) (*PayloadDetail, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, p := range m.data.Payloads {
		if p.SHA256 == sha {
			p = clonePayload(p)
			return &p, nil
		}
	}
	return nil, ErrNotFound
}

func normalizedBucket(bucket time.Duration) time.Duration {
	if bucket <= 0 {
		return time.Hour
	}
	return bucket
}

func emptyTrends() *TrendsReport {
	return &TrendsReport{
		Buckets: []TimeBucketMetric{}, TopProtocols: []CountMetric{}, TopPorts: []CountMetric{},
		TopSourceCountries: []CountMetric{}, TopSourceASNs: []CountMetric{},
		EmergingPayloads: []CountMetric{}, EmergingCampaigns: []CountMetric{},
	}
}

func topMetrics(counts map[string]int64) []CountMetric {
	metrics := make([]CountMetric, 0, len(counts))
	for value, count := range counts {
		metrics = append(metrics, CountMetric{Value: value, Count: count})
	}
	slices.SortFunc(metrics, func(a, b CountMetric) int {
		if order := cmp.Compare(b.Count, a.Count); order != 0 {
			return order
		}
		return cmp.Compare(a.Value, b.Value)
	})
	return metrics[:min(len(metrics), topLimit)]
}

func (m *MemoryStore) GetTrends(ctx context.Context, f TrendsFilter) (*TrendsReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	report := emptyTrends()
	buckets := map[time.Time]int64{}
	protocols, ports, countries := map[string]int64{}, map[string]int64{}, map[string]int64{}
	asns, payloads, campaigns := map[string]int64{}, map[string]int64{}, map[string]int64{}
	bucket := normalizedBucket(f.Bucket)
	origin := time.Date(2000, 1, 3, 0, 0, 0, 0, time.UTC)
	for _, a := range m.data.Attacks {
		if !inRange(a.StartedAt, f.From, f.To) {
			continue
		}
		delta := a.StartedAt.Sub(origin)
		remainder := delta % bucket
		if remainder < 0 {
			remainder += bucket
		}
		buckets[a.StartedAt.UTC().Add(-remainder)]++
		protocols[a.Protocol]++
		ports[strconv.Itoa(a.DestinationPort)]++
		if a.SourceCountry != "" {
			countries[a.SourceCountry]++
		}
		if a.ASN != 0 {
			asns[strconv.FormatInt(a.ASN, 10)]++
		}
		if a.Campaign != "" {
			campaigns[a.Campaign]++
		}
		for _, p := range m.data.Payloads {
			if p.observedIn(a.ID) {
				payloads[p.SHA256]++
			}
		}
	}
	for start, count := range buckets {
		report.Buckets = append(report.Buckets, TimeBucketMetric{Start: start, Count: count})
	}
	slices.SortFunc(report.Buckets, func(a, b TimeBucketMetric) int { return a.Start.Compare(b.Start) })
	report.TopProtocols, report.TopPorts, report.TopSourceCountries = topMetrics(protocols), topMetrics(ports), topMetrics(countries)
	report.TopSourceASNs, report.EmergingPayloads, report.EmergingCampaigns = topMetrics(asns), topMetrics(payloads), topMetrics(campaigns)
	return report, nil
}

func NewSampleMemoryStore() *MemoryStore {
	start := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	const sampleSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	a := Attack{ID: "demo-ssh-1", StartedAt: start, Sensor: "sensor-eu", Region: "eu-central",
		Protocol: "ssh", DestinationPort: 22, SourceIP: "192.0.2.10", SourceCountry: "DE", ASN: 64496,
		MITRETechniques: []string{"T1110"}, Campaign: "demo-credential-probing"}
	b := Attack{ID: "demo-http-1", StartedAt: start.Add(20 * time.Minute), Sensor: "sensor-us", Region: "us-east",
		Protocol: "http", DestinationPort: 80, SourceIP: "198.51.100.20", SourceCountry: "US", ASN: 64497}
	c := Attack{ID: "demo-ssh-2", StartedAt: start.Add(40 * time.Minute), Sensor: "sensor-us", Region: "us-east",
		Protocol: "ssh", DestinationPort: 22, SourceIP: "203.0.113.30", SourceCountry: "JP", ASN: 64498,
		MITRETechniques: []string{"T1110"}, Campaign: "demo-credential-probing"}
	return NewMemoryStore(MemoryData{
		Attacks: []Attack{a, b, c},
		Timelines: map[string][]TimelineEvent{
			a.ID: {
				{OccurredAt: start, Sequence: 0, Kind: "connection", Description: "SSH session opened"},
				{OccurredAt: start.Add(time.Second), Sequence: 1, Kind: "terminal_output", TerminalOutput: "demo login session\n"},
			},
			b.ID: {{OccurredAt: b.StartedAt, Kind: "request", Description: "HTTP request logged"}},
			c.ID: {{OccurredAt: c.StartedAt, Kind: "connection", Description: "SSH session opened"}},
		},
		Analyses: map[string]AttackAnalysis{
			a.ID: {Narrative: "Repeated login attempts were observed against a decoy account.",
				MITRETechniques: []string{"T1110"}, IOCs: []IOC{{Type: "ip", Value: a.SourceIP}}},
			b.ID: {Narrative: "A scan of the decoy web server was observed."},
		},
		Payloads: []PayloadDetail{{
			Payload:           Payload{SHA256: sampleSHA, SizeBytes: 120, FileType: "text/plain"},
			DecompiledSummary: "Synthetic text marker; no executable code.",
			Attacks:           []Attack{a, c}, RawObjectKey: "demo/markers/" + sampleSHA,
		}},
	})
}
