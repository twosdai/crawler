package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

var _ Writer = (*PostgresStore)(nil)

func (s *PostgresStore) SeedDemo(ctx context.Context) error {
	data := NewSampleMemoryStore().data
	for _, attack := range data.Attacks {
		if _, err := s.GetAttack(ctx, attack.ID); err == nil {
			continue
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		report := AttackReport{Attack: attack, Timeline: data.Timelines[attack.ID]}
		if analysis, ok := data.Analyses[attack.ID]; ok {
			report.Analysis = &analysis
		}
		for _, payload := range data.Payloads {
			if payload.observedIn(attack.ID) {
				report.Payloads = append(report.Payloads, payload)
			}
		}
		if err := s.SaveAttackReport(ctx, report); err != nil {
			return err
		}
	}
	return nil
}

func (s *PostgresStore) SaveAttackReport(ctx context.Context, report AttackReport) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	a := report.Attack
	result, err := tx.ExecContext(ctx, `
		INSERT INTO attack_ids (id, started_at) VALUES ($1, $2)
		ON CONFLICT (id) DO UPDATE SET started_at = EXCLUDED.started_at
		WHERE attack_ids.started_at = EXCLUDED.started_at`, a.ID, a.StartedAt)
	if err != nil {
		return fmt.Errorf("register attack: %w", err)
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("attack %q already has a different start time", a.ID)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO attacks (id, started_at, ended_at, sensor, region, protocol, destination_port, src_ip, src_country, asn, mitre_techniques, campaign)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9, $10, $11, $12)
		ON CONFLICT (id, started_at) DO UPDATE SET ended_at = EXCLUDED.ended_at, sensor = EXCLUDED.sensor,
		region = EXCLUDED.region, protocol = EXCLUDED.protocol, destination_port = EXCLUDED.destination_port,
		src_ip = EXCLUDED.src_ip, src_country = EXCLUDED.src_country, asn = EXCLUDED.asn,
		mitre_techniques = EXCLUDED.mitre_techniques, campaign = EXCLUDED.campaign`,
		a.ID, a.StartedAt, a.EndedAt, a.Sensor, a.Region, a.Protocol, a.DestinationPort,
		a.SourceIP, a.SourceCountry, a.ASN, textArray(a.MITRETechniques), a.Campaign); err != nil {
		return fmt.Errorf("save attack: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM attack_timeline_events WHERE attack_id = $1", a.ID); err != nil {
		return fmt.Errorf("clear attack timeline: %w", err)
	}
	for _, e := range report.Timeline {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO attack_timeline_events (attack_id, occurred_at, sequence, kind, description, terminal_output)
			VALUES ($1, $2, $3, $4, $5, $6)`, a.ID, e.OccurredAt, e.Sequence, e.Kind, e.Description, e.TerminalOutput); err != nil {
			return fmt.Errorf("save attack timeline: %w", err)
		}
	}
	if err := writeAnalysis(ctx, tx, a.ID, report.Analysis); err != nil {
		return fmt.Errorf("save attack analysis: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM attack_payloads WHERE attack_id = $1", a.ID); err != nil {
		return fmt.Errorf("clear attack payload links: %w", err)
	}
	for _, p := range report.Payloads {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO payloads (sha256, size_bytes, file_type, decompiled_summary, yara_hits, raw_object_key)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (sha256) DO UPDATE SET size_bytes = EXCLUDED.size_bytes, file_type = EXCLUDED.file_type,
			decompiled_summary = EXCLUDED.decompiled_summary, yara_hits = EXCLUDED.yara_hits, raw_object_key = EXCLUDED.raw_object_key
			WHERE NOT $7`,
			p.SHA256, p.SizeBytes, p.FileType, p.DecompiledSummary, textArray(p.YARAHits), p.RawObjectKey, p.isHashOnly()); err != nil {
			return fmt.Errorf("save payload: %w", err)
		}
		if len(p.Functions) > 0 {
			if err := writeFunctions(ctx, tx, p.SHA256, p.Functions); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO attack_payloads (attack_id, payload_sha256) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
			a.ID, p.SHA256); err != nil {
			return fmt.Errorf("link attack payload: %w", err)
		}
	}
	return tx.Commit()
}

func (p PayloadDetail) isHashOnly() bool {
	return p.FileType == "unknown" && p.SizeBytes == 0 && p.DecompiledSummary == "" && len(p.YARAHits) == 0 && p.RawObjectKey == ""
}

func writeAnalysis(ctx context.Context, tx *sql.Tx, id string, a *AttackAnalysis) error {
	if a == nil {
		_, err := tx.ExecContext(ctx, "DELETE FROM attack_analyses WHERE attack_id = $1", id)
		return err
	}
	iocs, err := MarshalJSONB(append([]IOC{}, a.IOCs...))
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO attack_analyses (attack_id, narrative, mitre_techniques, iocs, yara_rules, sigma_rules)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (attack_id) DO UPDATE SET narrative = EXCLUDED.narrative, mitre_techniques = EXCLUDED.mitre_techniques,
		iocs = EXCLUDED.iocs, yara_rules = EXCLUDED.yara_rules, sigma_rules = EXCLUDED.sigma_rules`,
		id, a.Narrative, textArray(a.MITRETechniques), iocs, textArray(a.YARARules), textArray(a.SigmaRules))
	return err
}

func textArray(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
