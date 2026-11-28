package db

import (
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

// A database created from fork/main records chat bridges as migration 15.
// The security lineage uses version 15 for session revocations. Until an
// explicit conversion is proven, opening either lineage with the wrong
// migration identity must fail before applying any later migration.
func TestMainMigration15LineageFailsClosed(t *testing.T) {
	dsn := scratchDSN(t, "mainlineage")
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
