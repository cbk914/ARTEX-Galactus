//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
