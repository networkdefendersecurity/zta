//go:build !windows

package sandbox

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/networkdefendersecurity/zta/internal/auditlog"
)

func TestShimLogsResolvedAskAsBlock(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "audit.jsonl")
	t.Setenv("ZTA_PROJECT_DIR", root)
	t.Setenv("ZTA_LOG", logPath)
	t.Setenv("ZTA_POLICY", "")
	t.Setenv("ZTA_SESSION", "test-session")

	if code := Shim("rm", []string{"-rf", "$TARGET"}); code != blockCode {
		t.Fatalf("Shim returned %d, want %d", code, blockCode)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec auditlog.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Decision != "block" || rec.Degraded != "ask->deny" {
		t.Errorf("logged decision=%q degraded=%q, want block and ask->deny", rec.Decision, rec.Degraded)
	}
}

func TestShimBlocksMissingSelectedPolicy(t *testing.T) {
	t.Setenv("ZTA_POLICY", filepath.Join(t.TempDir(), "missing.json"))
	t.Setenv("ZTA_LOG", "off")
	if code := Shim("echo", []string{"hello"}); code != blockCode {
		t.Fatalf("Shim returned %d, want %d for missing selected policy", code, blockCode)
	}
}
