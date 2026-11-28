package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "lineage conversion:", err)
		os.Exit(1)
	}
}

func run() error {
	apply := flag.Bool("apply", false, "apply the conversion after preflight")
	expectedDB := flag.String("expected-database", "", "expected database name")
	backupFile := flag.String("backup-file", "", "pre-conversion pg_dump archive")
	backupSHA := flag.String("backup-sha256", "", "SHA-256 of the backup archive")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		return fmt.Errorf("ARTEX_PG_DSN is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if !*apply {
		if err := db.InspectMainChatBridgeLineage(ctx, dsn); err != nil {
			return err
		}
		fmt.Println("Preflight passed: exact fork/main migration-15 lineage; no changes made.")
		return nil
	}
	if err := validateTargetAndBackup(dsn, *expectedDB, *backupFile, *backupSHA); err != nil {
		return err
	}
	if err := db.ConvertMainChatBridgeLineage(ctx, dsn); err != nil {
		return err
	}
	fmt.Println("Conversion committed: chat bridges at migration 18; security migrations 15-17 applied.")
	return nil
}

func validateTargetAndBackup(dsn, expectedDB, backupFile, backupSHA string) error {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return fmt.Errorf("ARTEX_PG_DSN must be a PostgreSQL URL")
	}
	database, err := url.PathUnescape(strings.TrimPrefix(u.EscapedPath(), "/"))
	if err != nil || database == "" || strings.Contains(database, "/") || u.Query().Has("database") {
		return fmt.Errorf("ARTEX_PG_DSN must name one database in its URL path")
	}
	if expectedDB == "" || database != expectedDB {
		return fmt.Errorf("expected database name does not match ARTEX_PG_DSN")
	}
	if backupFile == "" {
		return fmt.Errorf("backup file is required")
	}
	want, err := hex.DecodeString(backupSHA)
	if err != nil || len(want) != sha256.Size {
		return fmt.Errorf("backup SHA-256 must be 64 hexadecimal characters")
	}
	f, err := os.Open(backupFile)
	if err != nil {
		return fmt.Errorf("open backup: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat backup: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("backup must be a nonempty regular file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return fmt.Errorf("hash backup: %w", err)
	}
	if !equalBytes(hash.Sum(nil), want) {
		return fmt.Errorf("backup SHA-256 mismatch")
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
