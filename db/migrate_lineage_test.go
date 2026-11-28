package db

import (
	"context"
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func mainChatBridgeMigrations(t *testing.T) fstest.MapFS {
	t.Helper()
	prior := fstest.MapFS{}
	entries, err := fs.ReadDir(migrationsFS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() >= "0015_" {
			continue
		}
		content, err := fs.ReadFile(migrationsFS(), entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		prior[entry.Name()] = &fstest.MapFile{Data: content}
	}
	chatBridgeSQL, err := fs.ReadFile(migrationsFS(), "0018_chat_bridges.sql")
	if err != nil {
		t.Fatal(err)
	}
	prior["0015_chat_bridges.sql"] = &fstest.MapFile{Data: chatBridgeSQL}
	return prior
}

// A database created from fork/main records chat bridges as migration 15.
// The security lineage uses version 15 for session revocations. Opening the
// alternate lineage must fail until the explicit conversion has run.
func TestMainMigration15LineageFailsClosed(t *testing.T) {
	dsn := scratchDSN(t, "mainlineage")
	prior := mainChatBridgeMigrations(t)

	before, err := openWithMigrations(dsn, prior)
	if err != nil {
		t.Fatal(err)
	}
	task, err := before.CreateTaskWithOptions("synthetic lineage marker", "local fixture", TaskCreateOptions{})
	if err != nil {
		before.Close()
		t.Fatal(err)
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}

	if reopened, err := Open(dsn); err == nil {
		reopened.Close()
		t.Fatal("opening the alternate migration-15 lineage unexpectedly succeeded")
	} else if !strings.Contains(err.Error(), "database records file 0015_chat_bridges.sql") {
		t.Fatalf("unexpected migration conflict: %v", err)
	}

	inspect, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer inspect.Close()
	var count, version int
	if err := inspect.QueryRow(`SELECT count(*), max(version) FROM schema_migrations`).Scan(&count, &version); err != nil || count != 15 || version != 15 {
		t.Fatalf("migration ledger changed after refused upgrade: %d/%d: %v", count, version, err)
	}
	var name string
	if err := inspect.QueryRow(`SELECT description FROM tasks WHERE id=$1`, task.ID).Scan(&name); err != nil || name != "synthetic lineage marker" {
		t.Fatalf("task changed after refused upgrade: %q: %v", name, err)
	}
}

func TestConvertMainChatBridgeLineagePreservesData(t *testing.T) {
	dsn := scratchDSN(t, "mainconversion")
	before, err := openWithMigrations(dsn, mainChatBridgeMigrations(t))
	if err != nil {
		t.Fatal(err)
	}
	task, err := before.CreateTaskWithOptions("lineage conversion marker", "synthetic", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.Exec(`INSERT INTO chat_bridges(kind, config, allowed_chats, poll_offset) VALUES ('synthetic', '{"synthetic":true}', '["test-chat"]', 47)`); err != nil {
		t.Fatal(err)
	}
	var originalApplied time.Time
	if err := before.QueryRow(`SELECT applied_at FROM schema_migrations WHERE version=15`).Scan(&originalApplied); err != nil {
		t.Fatal(err)
	}
	if err := before.Close(); err != nil {
		t.Fatal(err)
	}
	if err := InspectMainChatBridgeLineage(context.Background(), dsn); err != nil {
		t.Fatalf("preflight rejected reviewed lineage: %v", err)
	}
	if err := ConvertMainChatBridgeLineage(context.Background(), dsn); err != nil {
		t.Fatalf("conversion failed: %v", err)
	}
	if err := ConvertMainChatBridgeLineage(context.Background(), dsn); err == nil {
		t.Fatal("one-shot converter accepted an already converted database")
	}
	after, err := Open(dsn)
	if err != nil {
		t.Fatalf("converted database did not open: %v", err)
	}
	defer after.Close()
	var count, version int
	if err := after.QueryRow(`SELECT count(*), max(version) FROM schema_migrations`).Scan(&count, &version); err != nil || count != 18 || version != 18 {
		t.Fatalf("converted migration ledger %d/%d: %v", count, version, err)
	}
	var migratedApplied time.Time
	if err := after.QueryRow(`SELECT applied_at FROM schema_migrations WHERE version=18 AND name='0018_chat_bridges.sql'`).Scan(&migratedApplied); err != nil || !migratedApplied.Equal(originalApplied) {
		t.Fatalf("chat bridge migration timestamp changed: %v %v", migratedApplied, err)
	}
	var description, config, allowed string
	var offset int64
	if err := after.QueryRow(`SELECT description FROM tasks WHERE id=$1`, task.ID).Scan(&description); err != nil || description != "lineage conversion marker" {
		t.Fatalf("task marker changed: %q %v", description, err)
	}
	if err := after.QueryRow(`SELECT config::text, allowed_chats::text, poll_offset FROM chat_bridges WHERE kind='synthetic'`).Scan(&config, &allowed, &offset); err != nil || config != `{"synthetic": true}` || allowed != `["test-chat"]` || offset != 47 {
		t.Fatalf("chat bridge data changed: config=%q allowed=%q offset=%d err=%v", config, allowed, offset, err)
	}
}

func TestConvertMainChatBridgeLineageRejectsAlteredLedger(t *testing.T) {
	dsn := scratchDSN(t, "mainaltered")
	before, err := openWithMigrations(dsn, mainChatBridgeMigrations(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.Exec(`UPDATE schema_migrations SET checksum='tampered' WHERE version=15`); err != nil {
		t.Fatal(err)
	}
	before.Close()
	if err := InspectMainChatBridgeLineage(context.Background(), dsn); err == nil {
		t.Fatal("preflight accepted a changed checksum")
	}
	if err := ConvertMainChatBridgeLineage(context.Background(), dsn); err == nil {
		t.Fatal("converter accepted a changed checksum")
	}
	check, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var count, version int
	if err := check.QueryRow(`SELECT count(*), max(version) FROM schema_migrations`).Scan(&count, &version); err != nil || count != 15 || version != 15 {
		t.Fatalf("altered ledger changed: %d/%d %v", count, version, err)
	}
}

func TestConvertMainChatBridgeLineageRollsBackOnDDLFailure(t *testing.T) {
	dsn := scratchDSN(t, "mainrollback")
	before, err := openWithMigrations(dsn, mainChatBridgeMigrations(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := before.Exec(`CREATE TABLE auth_session_revocations (wrong_column TEXT)`); err != nil {
		t.Fatal(err)
	}
	before.Close()
	if err := ConvertMainChatBridgeLineage(context.Background(), dsn); err == nil {
		t.Fatal("converter accepted a conflicting security table")
	}
	check, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer check.Close()
	var count, version int
	if err := check.QueryRow(`SELECT count(*), max(version) FROM schema_migrations`).Scan(&count, &version); err != nil || count != 15 || version != 15 {
		t.Fatalf("failed conversion changed the ledger: %d/%d %v", count, version, err)
	}
	var originalName string
	if err := check.QueryRow(`SELECT name FROM schema_migrations WHERE version=15`).Scan(&originalName); err != nil || originalName != "0015_chat_bridges.sql" {
		t.Fatalf("failed conversion changed migration 15: %q %v", originalName, err)
	}
}
