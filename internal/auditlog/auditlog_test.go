package auditlog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

func TestLog_WritesJSONL(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "") // use the default destination under root

	Log(root, &policy.Event{Agent: "claude-code", Session: "s1", Action: policy.ActionExec, Command: "rm -rf /"},
		policy.Decision{Outcome: policy.OutcomeDeny, Control: "AC-01", Rule: "destructive-delete"}, Metadata{})
	Log(root, &policy.Event{Agent: "claude-code", Action: policy.ActionExec, Command: "npm test"},
		policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})

	b, err := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	if err != nil {
		t.Fatalf("log not written: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 records, got %d", len(lines))
	}
	var first Record
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("record is not valid JSON: %v", err)
	}
	if first.Decision != "block" || first.Control != "AC-01" || first.Session != "s1" || first.Agent != "claude-code" {
		t.Errorf("unexpected record: %+v", first)
	}
	var second Record
	json.Unmarshal([]byte(lines[1]), &second)
	if second.Decision != "allow" {
		t.Errorf("second record decision = %q, want allow", second.Decision)
	}
}

// TestLog_KeepsRealisticCommands guards the cap against being lowered back to
// a value that clips ordinary work. A commit message written as a heredoc runs
// well past 512 bytes, and a clipped command cannot be re-analyzed: cutting it
// mid-quote yields text that fails to parse for reasons unrelated to what ran.
func TestLog_KeepsRealisticCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "")

	body := strings.Repeat("a line of commit message body\n", 40) // ~1.2 KB
	cmd := "git commit -m \"$(cat <<'EOF'\n" + body + "EOF\n)\""
	Log(root, &policy.Event{Action: policy.ActionExec, Command: cmd}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})

	b, _ := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("record is not valid JSON: %v", err)
	}
	if strings.HasSuffix(rec.Command, "…") {
		t.Errorf("a %d-byte command was clipped; cap is too low", len(cmd))
	}
	if rec.Command != cmd {
		t.Errorf("command was altered:\n got %q\nwant %q", rec.Command, cmd)
	}
}

// TestLog_CapsRunawayCommands checks the other end: the cap still applies, so a
// pathological command cannot produce a record too large to append atomically.
func TestLog_CapsRunawayCommands(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "")

	huge := "echo " + strings.Repeat("x", 64<<10)
	Log(root, &policy.Event{Action: policy.ActionExec, Command: huge}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})

	b, _ := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	var rec Record
	json.Unmarshal(b, &rec)
	if !strings.HasSuffix(rec.Command, "…") {
		t.Error("an oversized command should still be clipped")
	}
	if len(rec.Command) > maxCommand+4 {
		t.Errorf("clipped command is %d bytes, want <= %d", len(rec.Command), maxCommand+4)
	}
}

func TestLog_NeverRecordsContent(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "")
	secret := "AKIAIOSFODNN7EXAMPLE"
	Log(root, &policy.Event{Agent: "codex", Action: policy.ActionFileWrite, Path: "cfg.go", Content: secret},
		policy.Decision{Outcome: policy.OutcomeDeny, Control: "IO-02", Rule: "aws-access-key"}, Metadata{})

	b, _ := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	if strings.Contains(string(b), secret) {
		t.Fatalf("audit log leaked secret content: %s", b)
	}
	if !strings.Contains(string(b), "cfg.go") {
		t.Errorf("expected the path to be logged: %s", b)
	}
}

func TestLog_Disabled(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "off")
	Log(root, &policy.Event{Agent: "x", Action: policy.ActionExec, Command: "ls"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	if _, err := os.Stat(filepath.Join(root, ".zta", "logs", "audit.jsonl")); !os.IsNotExist(err) {
		t.Errorf("ZTA_LOG=off should write nothing, but a log exists")
	}
}

func TestLog_CustomPath(t *testing.T) {
	root := t.TempDir()
	custom := filepath.Join(root, "custom", "trail.jsonl")
	t.Setenv("ZTA_LOG", custom)
	Log(root, &policy.Event{Agent: "x", Action: policy.ActionExec, Command: "ls"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	if _, err := os.Stat(custom); err != nil {
		t.Errorf("ZTA_LOG path not honored: %v", err)
	}
}
