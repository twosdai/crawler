package storage

import (
	"context"
	"errors"
	"time"
)

var ErrNotFound = errors.New("not found")

type Attack struct {
	ID              string     `json:"id"`
	StartedAt       time.Time  `json:"started_at"`
	EndedAt         *time.Time `json:"ended_at,omitempty"`
	Sensor          string     `json:"sensor"`
	Region          string     `json:"region"`
	Protocol        string     `json:"protocol"`
	DestinationPort int        `json:"destination_port"`
	SourceIP        string     `json:"src_ip"`
	SourceCountry   string     `json:"src_country,omitempty"`
	ASN             int64      `json:"asn,omitempty"`
	MITRETechniques []string   `json:"mitre_techniques"`
	Campaign        string     `json:"campaign,omitempty"`
}

type TimelineEvent struct {
	OccurredAt     time.Time `json:"occurred_at"`
	Sequence       int64     `json:"sequence"`
	Kind           string    `json:"kind"`
	Description    string    `json:"description"`
	TerminalOutput string    `json:"terminal_output,omitempty"`
}

type IOC struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type AttackAnalysis struct {
	AttackID        string    `json:"attack_id"`
	Narrative       string    `json:"narrative"`
	MITRETechniques []string  `json:"mitre_techniques"`
	IOCs            []IOC     `json:"iocs"`
	YARARules       []string  `json:"yara_rules"`
	SigmaRules      []string  `json:"sigma_rules"`
	Payloads        []Payload `json:"payloads"`
}

type Payload struct {
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	FileType  string `json:"file_type"`
}

type PayloadDetail struct {
	Payload
	DecompiledSummary string   `json:"decompiled_summary"`
	YARAHits          []string `json:"yara_hits"`
	Attacks           []Attack `json:"attacks"`
	RawObjectKey      string   `json:"raw_object_key,omitempty"`
	// Functions is written with the payload and read through PayloadFunctions.
	Functions []Function `json:"-"`
}

type Function struct {
	Name            string   `json:"name"`
	Address         string   `json:"address"`
	Callees         []string `json:"callees"`
	Code            string   `json:"code"`
	RecoveredName   string   `json:"recovered_name,omitempty"`
	Package         string   `json:"package,omitempty"`
	SourceFile      string   `json:"source_file,omitempty"`
	SourceLine      int      `json:"source_line,omitempty"`
	StandardLibrary bool     `json:"standard_library,omitempty"`
	SymbolSource    string   `json:"symbol_source,omitempty"`
}

type FunctionAnnotation struct {
	Name    string            `json:"name,omitempty"`
	Summary string            `json:"summary"`
	Locals  map[string]string `json:"locals,omitempty"`
}

// SessionSummary is an attack session that captured at least one file.
type SessionSummary struct {
	ID        string
	StartedAt time.Time
	Protocol  string
	SourceIP  string
	FileCount int
}

type PayloadSummary struct {
	Payload
	YARAHits      []string
	FunctionCount int
	Decompiled    bool
	LastSeen      time.Time
}

type AttackFilter struct {
	From, To                                                 time.Time
	Sensor, Region, Protocol, SourceIP, MITRE, PayloadSHA256 string
	ASN                                                      int64
	Limit, Offset                                            int
}

type TrendsFilter struct {
	From, To time.Time
	Bucket   time.Duration
}

type TimeBucketMetric struct {
	Start time.Time `json:"start"`
	Count int64     `json:"count"`
}

type CountMetric struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

type TrendsReport struct {
	Buckets            []TimeBucketMetric `json:"buckets"`
	TopProtocols       []CountMetric      `json:"top_protocols"`
	TopPorts           []CountMetric      `json:"top_ports"`
	TopSourceCountries []CountMetric      `json:"top_source_countries"`
	TopSourceASNs      []CountMetric      `json:"top_source_asns"`
	EmergingPayloads   []CountMetric      `json:"emerging_payloads"`
	EmergingCampaigns  []CountMetric      `json:"emerging_campaigns"`
}

type Store interface {
	ListAttacks(context.Context, AttackFilter) ([]Attack, int, error)
	GetAttack(context.Context, string) (*Attack, error)
	GetAttackTimeline(context.Context, string) ([]TimelineEvent, error)
	GetAttackAnalysis(context.Context, string) (*AttackAnalysis, error)
	GetPayload(context.Context, string) (*PayloadDetail, error)
	GetTrends(context.Context, TrendsFilter) (*TrendsReport, error)
}

type AttackReport struct {
	Attack   Attack
	Timeline []TimelineEvent
	Analysis *AttackAnalysis
	Payloads []PayloadDetail
}

type Writer interface {
	SaveAttackReport(context.Context, AttackReport) error
}
