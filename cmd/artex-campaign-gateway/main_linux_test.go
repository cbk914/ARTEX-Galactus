//go:build linux

package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestPrivateDSNRequiresOwnedRegularMode0400File(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "gateway-dsn")
	write := func(value string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
	}
	write("postgres://gateway:synthetic@db:5432/artex\n")
	got, err := privateDSN(path)
	if err != nil || got != "postgres://gateway:synthetic@db:5432/artex" {
		t.Fatalf("private credential read failed: %v", err)
	}
	if err := os.Chmod(path, 0o440); err != nil {
		t.Fatal(err)
	}
	if _, err := privateDSN(path); err == nil {
		t.Fatal("accepted group-readable credential")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := privateDSN(path); err == nil {
		t.Fatal("accepted linked credential")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	write(strings.Repeat("a", 4097))
	if _, err := privateDSN(path); err == nil {
		t.Fatal("accepted oversized credential")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	write("postgres://db/first\nsecond")
	if _, err := privateDSN(path); err == nil {
		t.Fatal("accepted multiline credential")
	}
}

// The DSN must name a disposable database whose PUBLIC TEMP grant is revoked.
func TestRestrictedCampaignRole(t *testing.T) {
	dsn := os.Getenv("ARTEX_GATEWAY_ROLE_TEST_DSN")
	if dsn == "" {
		t.Skip("disposable gateway database not configured")
	}
	u, err := url.Parse(dsn)
	if err != nil || strings.Trim(u.Path, "/") == "" {
		t.Fatal("invalid disposable gateway DSN")
	}
	store, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Exec(`SELECT setval('tasks_id_seq',$1,false)`, time.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	task, err := store.CreateTaskWithOptions("synthetic gateway role", "local role check", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	role := fmt.Sprintf("artex_gateway_%d", task.ID)
	if _, err := store.Exec("CREATE ROLE " + role + " LOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := store.Exec("DROP OWNED BY " + role); err != nil {
			t.Error(err)
		}
		if _, err := store.Exec("DROP ROLE " + role); err != nil {
			t.Error(err)
		}
	}()
	for _, grant := range []string{
		"GRANT USAGE ON SCHEMA public TO " + role,
		"GRANT SELECT (id,deleted_at) ON tasks TO " + role,
		"GRANT SELECT ON campaign_network_rules,campaign_network_rule_revocations TO " + role,
		"GRANT INSERT ON campaign_network_denials TO " + role,
		"GRANT USAGE ON SEQUENCE campaign_network_denials_id_seq TO " + role,
	} {
		if _, err := store.Exec(grant); err != nil {
			t.Fatal(err)
		}
	}
	u.User = url.User(role)
	conn, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if err := conn.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID); err != nil {
		t.Fatalf("dedicated campaign role rejected: %v", err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID+1); err == nil {
		t.Fatal("campaign role accepted another task")
	}
	if _, err := store.Exec("GRANT SELECT ON tasks TO " + role); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID); err == nil {
		t.Fatal("broad task read was accepted")
	}
	if _, err := store.Exec("REVOKE SELECT ON tasks FROM " + role); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Exec("GRANT SELECT (id,deleted_at) ON tasks TO " + role); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID); err != nil {
		t.Fatalf("role did not recover after revocation: %v", err)
	}
	database := `"` + strings.ReplaceAll(strings.TrimPrefix(u.Path, "/"), `"`, `""`) + `"`
	if _, err := store.Exec("GRANT TEMP ON DATABASE " + database + " TO " + role); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID); err == nil {
		t.Fatal("temporary-table privilege was accepted")
	}
	if _, err := store.Exec("REVOKE TEMP ON DATABASE " + database + " FROM " + role); err != nil {
		t.Fatal(err)
	}
	if err := verifyRestrictedRole(ctx, conn, task.ID); err != nil {
		t.Fatalf("role did not recover after temporary privilege revocation: %v", err)
	}
}
