package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestValidateTargetAndBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backup.dump")
	data := []byte("synthetic backup fixture")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	checksum := hex.EncodeToString(sum[:])
	dsn := "postgres://operator:synthetic@localhost:5432/artex?sslmode=disable"
	if err := validateTargetAndBackup(dsn, "artex", path, checksum); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, dsn, expected, path, checksum string }{
		{"database mismatch", dsn, "other", path, checksum},
		{"database override", dsn + "&database=other", "artex", path, checksum},
		{"missing backup", dsn, "artex", filepath.Join(t.TempDir(), "missing"), checksum},
		{"wrong checksum", dsn, "artex", path, hex.EncodeToString(make([]byte, 32))},
		{"malformed checksum", dsn, "artex", path, "bad"},
		{"keyword DSN", "host=localhost dbname=artex", "artex", path, checksum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateTargetAndBackup(tc.dsn, tc.expected, tc.path, tc.checksum); err == nil {
				t.Fatal("unsafe conversion precondition accepted")
			}
		})
	}
}
