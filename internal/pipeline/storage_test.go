package pipeline

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/twosdai/crawler/internal/storage"
)

func TestDatabaseFunctionsPreservesSymbolMetadata(t *testing.T) {
	in := storage.Function{Name: "main", SymbolSource: TruncatedELF + ": Ghidra", RecoveredName: "main.main",
		Package: "main", SourceFile: "main.go", SourceLine: 4, StandardLibrary: true, Callees: []string{"foo\x00"}}
	want := in
	want.Callees = []string{"foo\uFFFD"}
	if got := databaseFunctions([]storage.Function{in}); !reflect.DeepEqual(got, []storage.Function{want}) || in.Callees[0] != "foo\x00" {
		t.Fatalf("database functions = %+v; want %+v without modifying input", got, want)
	}
}

func TestToAttackReport(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	timeline := ReplayTimeline{StartTime: start, SrcIP: "::ffff:192.0.2.1", DstPort: 22, Protocol: "ssh"}
	job := AnalysisJob{SessionID: "session", SensorID: "sensor"}
	empty, err := ToAttackReport(PipelineReport{Timeline: timeline}, job, "")
	if err != nil || empty.Attack.ID != job.SessionID || empty.Attack.SourceIP != "192.0.2.1" ||
		empty.Analysis != nil || empty.Attack.EndedAt != nil || len(empty.Timeline) != 0 || len(empty.Payloads) != 0 {
		t.Fatalf("empty report: %+v, %v", empty, err)
	}

	timeline.EndTime = start.Add(time.Second)
	timeline.Events = []TimelineEvent{{Timestamp: start, Sequence: 1, Kind: "tty_output", Detail: "out\x00"}}
	report, err := ToAttackReport(PipelineReport{
		Timeline: timeline, IOCs: IOCSet{IPs: []string{"198.51.100.10"}},
		AIAnalysis: &AIAnalysisResult{
			Narrative: "analysis", MITREAttack: []MITRETechnique{{TechniqueID: "T1110"}},
			IOCs:           IOCSet{IPs: []string{"198.51.100.10"}},
			SuggestedRules: []SuggestedRule{{Format: "yara", Rule: "rule text"}, {Format: "sigma", Rule: "sigma text"}},
		},
		Payloads: []StaticAnalysisResult{{Format: FormatBash, SizeBytes: 10}},
	}, job, "local")
	if err != nil || report.Attack.Region != "local" || report.Attack.Sensor != "sensor" || !timeline.EndTime.Equal(*report.Attack.EndedAt) ||
		len(report.Timeline) != 1 || report.Timeline[0].TerminalOutput != "out\uFFFD" ||
		report.Analysis.Narrative != "analysis" || len(report.Analysis.IOCs) != 1 ||
		len(report.Analysis.YARARules) != 1 || len(report.Analysis.SigmaRules) != 1 ||
		len(report.Attack.MITRETechniques) != 1 || len(report.Payloads) != 1 || report.Payloads[0].FileType != "bash" {
		t.Fatalf("mapped report: %+v, %v", report, err)
	}
	timeline.DstPort = 0
	if _, err := ToAttackReport(PipelineReport{Timeline: timeline}, job, ""); err == nil {
		t.Fatal("accepted missing destination port")
	}
}

func TestToAttackReportLinksMissingPayload(t *testing.T) {
	known := strings.Repeat("a", 64)
	missing := strings.Repeat("b", 64)
	timeline := ReplayTimeline{StartTime: time.Now(), SrcIP: "192.0.2.1", DstPort: 22, Protocol: "ssh"}
	original, err := ToAttackReport(PipelineReport{
		Timeline: timeline, Payloads: []StaticAnalysisResult{{SHA256: known, Format: FormatBash, SizeBytes: 10}},
	}, AnalysisJob{SessionID: "original"}, "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ToAttackReport(PipelineReport{Timeline: timeline}, AnalysisJob{
		SessionID: "second", PayloadSHAs: []string{known, missing, missing, "abc", strings.Repeat("X", 64), strings.ToUpper(missing)},
	}, "")
	if err != nil || len(second.Payloads) != 2 || second.Payloads[0].SHA256 != known ||
		second.Payloads[1].SHA256 != missing || second.Payloads[1].FileType != "unknown" {
		t.Fatalf("hash-only payloads: %+v, %v", second.Payloads, err)
	}
	ctx := context.Background()
	store := storage.NewMemoryStore(storage.MemoryData{})
	for _, report := range []storage.AttackReport{original, second} {
		if err := store.SaveAttackReport(ctx, report); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := store.GetPayload(ctx, missing); err != nil || p.FileType != "unknown" ||
		len(p.Attacks) != 1 || p.Attacks[0].ID != "second" {
		t.Fatalf("missing artifact link: %+v, %v", p, err)
	}
	if p, err := store.GetPayload(ctx, known); err != nil || p.FileType != "bash" || p.SizeBytes != 10 || len(p.Attacks) != 2 {
		t.Fatalf("existing artifact metadata: %+v, %v", p, err)
	}
}
