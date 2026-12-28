package storage

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPostgresBrowserStorage(t *testing.T) {
	dsn := os.Getenv("CRAWLER_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("CRAWLER_TEST_DATABASE_URL is not configured")
	}
	ctx := context.Background()
	db, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	store := NewPostgresStore(db)
	sha, scope := strings.Repeat("e", 64), "test-"+t.Name()+time.Now().Format(time.RFC3339Nano)
	cleanup := func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM payloads WHERE sha256 = $1", sha)
		_, _ = db.ExecContext(ctx, "DELETE FROM ai_usage WHERE scope = $1", scope)
	}
	cleanup()
	defer cleanup()
	if _, err := db.ExecContext(ctx, "INSERT INTO payloads (sha256, size_bytes, file_type) VALUES ($1, 3, 'elf')", sha); err != nil {
		t.Fatal(err)
	}
	missing, err := store.PayloadsWithoutFunctions(ctx)
	if err != nil || !slices.Contains(missing, sha) {
		t.Fatalf("missing = %v, %v", missing, err)
	}
	want := []Function{{Name: "main", Address: "1000", Callees: []string{`odd"name,{}`}, Code: "int main(){}",
		RecoveredName: "main.main", Package: "main", SourceFile: "main.go", SourceLine: 42, SymbolSource: "pclntab + moduledata"},
		{Name: "a", Code: "x", StandardLibrary: true}}
	annotation := FunctionAnnotation{Name: "describe", Summary: "Summary", Locals: map[string]string{"x": "value"}}
	if err := store.SaveFunctionAnnotation(ctx, sha, "key", annotation); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.SavePayloadFunctions(ctx, sha, want); err != nil {
			t.Fatal(err)
		}
	}
	got, err := store.PayloadFunctions(ctx, sha)
	if err != nil || len(got) != 2 || got[0].Name != "main" || !slices.Equal(got[0].Callees, want[0].Callees) {
		t.Fatalf("functions = %+v, %v", got, err)
	}
	if got[0].RecoveredName != "main.main" || got[0].Package != "main" || got[0].SourceFile != "main.go" ||
		got[0].SourceLine != 42 || got[0].SymbolSource != want[0].SymbolSource || got[0].StandardLibrary || !got[1].StandardLibrary {
		t.Fatalf("function metadata = %+v", got)
	}
	if found, err := store.NativePayloadByPrefix(ctx, sha); err != nil || found != sha {
		t.Fatalf("indexed native payload = %q, %v", found, err)
	}
	if cached, err := store.GetFunctionAnnotation(ctx, sha, "key"); err != nil ||
		cached == nil || cached.Name != annotation.Name || cached.Summary != annotation.Summary || cached.Locals["x"] != "value" {
		t.Fatalf("cached annotation = %+v, %v", cached, err)
	}
	if cached, err := store.GetFunctionAnnotation(ctx, sha, "another-key"); err != nil || cached != nil {
		t.Fatalf("cache miss = %+v, %v", cached, err)
	}
	payloads, err := store.ListPayloads(ctx, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(payloads, func(p PayloadSummary) bool { return p.SHA256 == sha })
	if index < 0 || payloads[index].FunctionCount != 2 {
		t.Fatalf("payload summary missing: %+v", payloads)
	}

	rest, err := store.ListPayloads(ctx, 1000, 1)
	if err != nil || len(payloads) < 1000 && len(rest) != len(payloads)-1 {
		t.Fatalf("offset page = %d of %d, %v", len(rest), len(payloads), err)
	}

	session := "session-" + scope
	defer func() { _, _ = db.ExecContext(ctx, "DELETE FROM attack_ids WHERE id = $1", session) }()
	if err := store.SaveAttackReport(ctx, AttackReport{
		Attack:   Attack{ID: session, StartedAt: time.Now().UTC().Truncate(time.Second), Sensor: "s", Region: "r", Protocol: "ssh", DestinationPort: 22, SourceIP: "192.0.2.9"},
		Payloads: []PayloadDetail{{Payload: Payload{SHA256: sha, SizeBytes: 3, FileType: "elf"}}},
	}); err != nil {
		t.Fatal(err)
	}
	files, err := store.SessionFiles(ctx, session, 10, 0)
	if err != nil || len(files) != 1 || files[0].SHA256 != sha {
		t.Fatalf("session files = %+v, %v", files, err)
	}
	if files, err = store.SessionFiles(ctx, session, 10, 1); err != nil || len(files) != 0 {
		t.Fatalf("session files past the end = %+v, %v", files, err)
	}
	sessions, err := store.ListSessions(ctx, 1000, 0)
	if err != nil || !slices.ContainsFunc(sessions, func(v SessionSummary) bool {
		return v.ID == session && v.FileCount == 1 && v.SourceIP == "192.0.2.9"
	}) {
		t.Fatalf("sessions = %+v, %v", sessions, err)
	}

	ledger := store.TokenLedger(scope)
	day := time.Now()
	for _, step := range []struct {
		tokens int64
		want   bool
	}{{101, false}, {60, true}, {50, false}, {40, true}, {1, false}} {
		ok, err := ledger.Reserve(ctx, day, step.tokens, 100)
		if err != nil || ok != step.want {
			t.Fatalf("Reserve(%d) = %v, %v", step.tokens, ok, err)
		}
	}
	if err := ledger.Adjust(ctx, day, -30); err != nil {
		t.Fatal(err)
	}
	if ok, err := ledger.Reserve(ctx, day, 30, 100); err != nil || !ok {
		t.Fatalf("after adjust = %v, %v", ok, err)
	}
}
