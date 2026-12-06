package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/msjurset/swho/internal/who"
)

func TestVersionFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}
	if got := strings.TrimSpace(stdout.String()); got != "swho "+version {
		t.Errorf("stdout = %q, want %q", got, "swho "+version)
	}
}

func TestCompletionFlags(t *testing.T) {
	for _, shell := range []string{"zsh", "bash"} {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-completion", shell}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("shell=%s exit code=%d stderr=%q", shell, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "_swho") {
			t.Errorf("shell=%s completion missing _swho", shell)
		}
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-completion", "fish"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("invalid shell exit code = %d, want 2", code)
	}
}

func TestHelpFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-h"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if !strings.Contains(stderr.String(), "Usage:") {
		t.Errorf("help output missing Usage: %q", stderr.String())
	}
}

func TestInvalidFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-nonexistent"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
}

func TestFileTargetJSON(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(p, []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-json", p}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %q", code, stderr.String())
	}

	var res who.TargetResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("invalid json: %v\nraw: %s", err, stdout.String())
	}
	if res.File == nil {
		t.Fatal("expected File info in JSON result")
	}
	if res.File.Owner == "" {
		t.Error("expected non-empty file owner")
	}
}

func TestReadTargetsFromReader(t *testing.T) {
	in := strings.NewReader("example.com\n  :5432  pid:100\n\n")
	got := readTargetsFromReader(in)
	if len(got) != 3 || got[0] != "example.com" || got[1] != ":5432" || got[2] != "pid:100" {
		t.Fatalf("readTargetsFromReader = %v", got)
	}
}
