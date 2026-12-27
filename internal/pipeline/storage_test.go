package pipeline

import (
	"testing"
	"time"
)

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
