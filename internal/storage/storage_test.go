package storage

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	start := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	a := Attack{ID: "first", StartedAt: start, EndedAt: &start, Sensor: "eu-1", Region: "eu", Protocol: "ssh",
		DestinationPort: 22, SourceIP: "192.0.2.1", SourceCountry: "DE", ASN: 64496, MITRETechniques: []string{"T1110"}, Campaign: "demo"}
	b := Attack{ID: "second", StartedAt: start.Add(time.Hour), Sensor: "us-1", Region: "us", Protocol: "http",
		DestinationPort: 80, SourceIP: "192.0.2.2"}
	sha := strings.Repeat("a", 64)
	m := NewMemoryStore(MemoryData{
		Attacks:   []Attack{a, b},
		Timelines: map[string][]TimelineEvent{a.ID: {{OccurredAt: start, Sequence: 2}, {OccurredAt: start, Sequence: 1}}},
		Analyses:  map[string]AttackAnalysis{a.ID: {Narrative: "Demo", IOCs: []IOC{{Type: "ip", Value: a.SourceIP}}}},
		Payloads:  []PayloadDetail{{Payload: Payload{SHA256: sha}, Attacks: []Attack{a}}},
	})
	for _, tc := range []struct {
		label  string
		filter AttackFilter
		total  int
		ids    []string
	}{
		{"order", AttackFilter{}, 2, []string{"second", "first"}},
		{"pagination", AttackFilter{Limit: 1, Offset: 1}, 2, []string{"first"}},
		{"empty page", AttackFilter{Offset: 2}, 2, nil},
		{"from", AttackFilter{From: b.StartedAt}, 1, []string{"second"}},
		{"to", AttackFilter{To: b.StartedAt}, 1, []string{"first"}},
		{"sensor", AttackFilter{Sensor: a.Sensor}, 1, []string{"first"}},
		{"region", AttackFilter{Region: b.Region}, 1, []string{"second"}},
		{"protocol", AttackFilter{Protocol: b.Protocol}, 1, []string{"second"}},
		{"ip", AttackFilter{SourceIP: a.SourceIP}, 1, []string{"first"}},
		{"asn", AttackFilter{ASN: a.ASN}, 1, []string{"first"}},
		{"mitre", AttackFilter{MITRE: "T1110"}, 1, []string{"first"}},
		{"payload", AttackFilter{PayloadSHA256: sha}, 1, []string{"first"}},
		{"missing payload", AttackFilter{PayloadSHA256: strings.Repeat("b", 64)}, 0, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			attacks, total, err := m.ListAttacks(ctx, tc.filter)
			var ids []string
			for _, attack := range attacks {
				ids = append(ids, attack.ID)
			}
			if err != nil || attacks == nil || total != tc.total || !slices.Equal(ids, tc.ids) {
				t.Fatalf("got %v, %d, %v", ids, total, err)
			}
		})
	}

	a.MITRETechniques[0] = "changed input"
	got, err := m.GetAttack(ctx, a.ID)
	if err != nil || got.MITRETechniques[0] != "T1110" {
		t.Fatalf("stored attack aliases input: %+v %v", got, err)
	}
	got.MITRETechniques[0] = "changed output"
	*got.EndedAt = time.Time{}
	got, err = m.GetAttack(ctx, a.ID)
	if err != nil || got.MITRETechniques[0] != "T1110" || !got.EndedAt.Equal(start) {
		t.Fatalf("stored attack aliases output: %+v %v", got, err)
	}
	events, err := m.GetAttackTimeline(ctx, a.ID)
	if err != nil || len(events) != 2 || events[0].Sequence != 1 {
		t.Fatalf("got events %+v: %v", events, err)
	}
	empty, err := m.GetAttackTimeline(ctx, b.ID)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("got empty timeline %+v: %v", empty, err)
	}
	analysis, err := m.GetAttackAnalysis(ctx, a.ID)
	if err != nil || analysis.AttackID != a.ID || len(analysis.Payloads) != 1 || analysis.Payloads[0].SHA256 != sha {
		t.Fatalf("got analysis %+v: %v", analysis, err)
	}
	payload, err := m.GetPayload(ctx, sha)
	if err != nil || len(payload.Attacks) != 1 || payload.Attacks[0].ID != a.ID {
		t.Fatalf("got payload %+v: %v", payload, err)
	}
	_, attackErr := m.GetAttack(ctx, "missing")
	_, timelineErr := m.GetAttackTimeline(ctx, "missing")
	_, analysisErr := m.GetAttackAnalysis(ctx, b.ID)
	_, payloadErr := m.GetPayload(ctx, "missing")
	for _, err := range []error{attackErr, timelineErr, analysisErr, payloadErr} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("got %v, want ErrNotFound", err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := m.ListAttacks(canceled, AttackFilter{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	report, err := m.GetTrends(ctx, TrendsFilter{From: start, To: b.StartedAt})
	if err != nil || len(report.Buckets) != 1 || !report.Buckets[0].Start.Equal(start) || report.Buckets[0].Count != 1 {
		t.Fatalf("got report %+v: %v", report, err)
	}
	for _, want := range []struct {
		items []CountMetric
		value string
	}{
		{report.TopProtocols, "ssh"}, {report.TopPorts, "22"}, {report.TopSourceCountries, "DE"},
		{report.TopSourceASNs, "64496"}, {report.EmergingPayloads, sha}, {report.EmergingCampaigns, "demo"},
	} {
		if !slices.Equal(want.items, []CountMetric{{Value: want.value, Count: 1}}) {
			t.Errorf("got %v, want count for %s", want.items, want.value)
		}
	}
	report, err = m.GetTrends(ctx, TrendsFilter{To: start})
	if err != nil || report.Buckets == nil || len(report.Buckets) != 0 || report.TopSourceASNs == nil || len(report.TopSourceASNs) != 0 {
		t.Fatalf("got empty report %+v: %v", report, err)
	}
}

func TestMigrationFiles(t *testing.T) {
	migrations, err := MigrationFiles()
	if err != nil || len(migrations) == 0 || migrations[0].Name != "001_initial_schema.sql" {
		t.Fatalf("unexpected migration list: %v, %v", len(migrations), err)
	}
	if len(migrations) < 4 || migrations[3].Name != "004_malware_browser.sql" || migrations[1].Name != "002_pipeline_state.sql" || migrations[2].Name != "003_pipeline_hardening.sql" {
		t.Fatal("missing pipeline state or hardening migration")
	}
	for _, required := range []string{"create_hypertable('attacks', 'started_at')", "create_hypertable('attack_timeline_events', 'occurred_at')",
		"CREATE TABLE attack_analyses", "CREATE TABLE payloads", "CREATE TABLE attack_payloads", "CREATE TABLE api_keys"} {
		if !strings.Contains(migrations[0].SQL, required) {
			t.Errorf("initial migration missing %q", required)
		}
	}
	for i := 1; i < len(migrations); i++ {
		if migrations[i-1].Name >= migrations[i].Name {
			t.Errorf("migrations out of order at %s", migrations[i].Name)
		}
	}
}

func TestMemorySaveAttackReport(t *testing.T) {
	ctx := context.Background()
	m := NewMemoryStore(MemoryData{})
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	report := AttackReport{
		Attack:   Attack{ID: "saved", StartedAt: start, Protocol: "ssh", DestinationPort: 22, SourceIP: "192.0.2.1"},
		Timeline: []TimelineEvent{{OccurredAt: start, Sequence: 2}, {OccurredAt: start, Sequence: 1}},
		Analysis: &AttackAnalysis{Narrative: "first report"},
		Payloads: []PayloadDetail{{Payload: Payload{SHA256: strings.Repeat("a", 64)}}},
	}
	if err := m.SaveAttackReport(ctx, report); err != nil {
		t.Fatal(err)
	}
	events, err := m.GetAttackTimeline(ctx, report.Attack.ID)
	if err != nil || len(events) != 2 || events[0].Sequence != 1 {
		t.Fatalf("saved timeline: %v, %v", events, err)
	}
	analysis, err := m.GetAttackAnalysis(ctx, report.Attack.ID)
	if err != nil || len(analysis.Payloads) != 1 {
		t.Fatalf("saved analysis: %+v, %v", analysis, err)
	}
	sha := report.Payloads[0].SHA256
	if err := m.SaveAttackReport(ctx, AttackReport{Attack: report.Attack}); err != nil {
		t.Fatal(err)
	}
	events, err = m.GetAttackTimeline(ctx, report.Attack.ID)
	if err != nil || events == nil || len(events) != 0 {
		t.Fatalf("cleared timeline: %v, %v", events, err)
	}
	if _, err := m.GetAttackAnalysis(ctx, report.Attack.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cleared analysis: %v", err)
	}
	payload, err := m.GetPayload(ctx, sha)
	if err != nil || len(payload.Attacks) != 0 {
		t.Fatalf("cleared payload links: %+v, %v", payload, err)
	}
	report.Attack.StartedAt = start.Add(time.Hour)
	if err := m.SaveAttackReport(ctx, report); err == nil {
		t.Fatal("accepted conflicting attack start")
	}
}
