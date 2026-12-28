package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/twosdai/crawler/internal/storage"
)

func ToAttackReport(report PipelineReport, job AnalysisJob, region string) (storage.AttackReport, error) {
	tl := report.Timeline
	id := report.SessionID
	if id == "" {
		id = job.SessionID
	}
	if id == "" || tl.StartTime.IsZero() {
		return storage.AttackReport{}, errors.New("attack report requires a session ID and start time")
	}
	ip, err := netip.ParseAddr(tl.SrcIP)
	if err != nil || ip.Zone() != "" {
		return storage.AttackReport{}, fmt.Errorf("session %q requires a valid source IP", id)
	}
	if tl.DstPort < 1 || tl.DstPort > 65535 {
		return storage.AttackReport{}, fmt.Errorf("session %q requires a valid destination port", id)
	}
	sensor := report.SensorID
	if sensor == "" {
		sensor = job.SensorID
	}
	if region == "" {
		region = job.Region
	}
	result := storage.AttackReport{Attack: storage.Attack{
		ID: databaseText(id), StartedAt: tl.StartTime, Sensor: databaseText(sensor), Region: databaseText(region),
		Protocol: databaseText(tl.Protocol), DestinationPort: tl.DstPort, SourceIP: ip.Unmap().String(),
	}}
	if !tl.EndTime.IsZero() {
		result.Attack.EndedAt = &tl.EndTime
	}
	for _, event := range tl.Events {
		e := storage.TimelineEvent{
			OccurredAt: event.Timestamp, Sequence: int64(event.Sequence), Kind: databaseText(event.Kind),
		}
		if event.Kind == "tty_output" {
			e.TerminalOutput = databaseText(event.Detail)
		} else {
			e.Description = databaseText(event.Detail)
		}
		result.Timeline = append(result.Timeline, e)
	}
	if ai := report.AIAnalysis; ai != nil {
		a := &storage.AttackAnalysis{AttackID: result.Attack.ID, Narrative: databaseText(ai.Narrative)}
		for _, technique := range ai.MITREAttack {
			a.MITRETechniques = append(a.MITRETechniques, databaseText(technique.TechniqueID))
		}
		iocs := MergeIOCs(report.IOCs, ai.IOCs)
		for _, group := range []struct {
			kind   string
			values []string
		}{
			{"ip", iocs.IPs},
			{"domain", iocs.Domains},
			{"url", iocs.URLs},
			{"wallet", iocs.Wallets},
			{"persistence", iocs.Persistence},
			{"hash", iocs.Hashes},
		} {
			for _, value := range group.values {
				a.IOCs = append(a.IOCs, storage.IOC{Type: group.kind, Value: databaseText(value)})
			}
		}
		for _, rule := range ai.SuggestedRules {
			switch strings.ToLower(rule.Format) {
			case "yara":
				a.YARARules = append(a.YARARules, databaseText(rule.Rule))
			case "sigma":
				a.SigmaRules = append(a.SigmaRules, databaseText(rule.Rule))
			}
		}
		result.Attack.MITRETechniques = a.MITRETechniques
		result.Analysis = a
	}
	seen := make(map[string]struct{}, len(report.Payloads)+len(job.PayloadSHAs))
	for _, payload := range report.Payloads {
		seen[payload.SHA256] = struct{}{}
		ruleMatches := make([]string, len(payload.RuleMatches))
		for i, match := range payload.RuleMatches {
			ruleMatches[i] = databaseText(match)
		}
		summary := databaseText(payload.DecompiledCode)
		if payload.TruncatedELF && summary != "" {
			summary = TruncatedELFSummaryPrefix + summary
		}
		result.Payloads = append(result.Payloads, storage.PayloadDetail{
			Payload:           storage.Payload{SHA256: payload.SHA256, SizeBytes: payload.SizeBytes, FileType: string(payload.Format)},
			DecompiledSummary: summary, YARAHits: ruleMatches,
			Functions: databaseFunctions(payload.Functions),
		})
	}
	for _, hash := range job.PayloadSHAs {
		if _, ok := seen[hash]; ok || len(hash) != sha256.Size*2 || hash != strings.ToLower(hash) {
			continue
		}
		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}
		seen[hash] = struct{}{}
		result.Payloads = append(result.Payloads, storage.PayloadDetail{
			Payload: storage.Payload{SHA256: hash, FileType: string(FormatUnknown)},
		})
	}
	return result, nil
}

func databaseFunctions(functions []storage.Function) []storage.Function {
	out := make([]storage.Function, len(functions))
	for i, f := range functions {
		callees := make([]string, len(f.Callees))
		for j, callee := range f.Callees {
			callees[j] = databaseText(callee)
		}
		f.Name, f.Address, f.Code = databaseText(f.Name), databaseText(f.Address), databaseText(f.Code)
		f.RecoveredName, f.Package = databaseText(f.RecoveredName), databaseText(f.Package)
		f.SourceFile, f.SymbolSource = databaseText(f.SourceFile), databaseText(f.SymbolSource)
		f.Callees = callees
		out[i] = f
	}
	return out
}

func databaseText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}
