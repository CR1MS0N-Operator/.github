package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestInvalidFormatLeavesOutputUntouched(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.json")
	if err := os.WriteFile(out, []byte("previous"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"scan", "-no-git", "-format", "yaml", "-out", out, dir}, io.Discard, io.Discard); code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if b, _ := os.ReadFile(out); string(b) != "previous" {
		t.Fatalf("output file changed to %q", b)
	}
}

func TestOutFileWritten(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(t.TempDir(), "report.json")
	if code := run([]string{"scan", "-no-git", "-format", "json", "-out", out, dir}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("exit = %d, want 0", code)
	}
	if b, err := os.ReadFile(out); err != nil || len(b) == 0 {
		t.Fatalf("report not written: %v", err)
	}
}
