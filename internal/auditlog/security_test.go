package auditlog

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

func TestLogSanitizesSensitiveValuesAndMetadata(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "")
	secret := "fixture-bearer-value"
	command := "API_TOKEN=fixture-env-value curl -H 'Authorization: Bearer " + secret + "' 'https://example.test/?access_token=fixture-query-value'"
	res, _ := shellast.Parse(command)
	code := 2
	Log(root, &policy.Event{Agent: "claude-code", Action: policy.ActionExec, Command: command}, policy.Decision{
		Outcome: policy.OutcomeDeny,
		Shell:   res,
	}, Metadata{
		Adapter: "claude-code", RequestedTool: "Bash",
		ContainmentSupport: "supported", ContainmentState: "unknown",
		ContainmentEvidence: "hook-protocol-no-runtime-signal", HookExitCode: &code,
	})

	b, err := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"fixture-env-value", secret, "fixture-query-value"} {
		if strings.Contains(string(b), raw) {
			t.Fatalf("audit output leaked %q: %s", raw, b)
		}
	}
	var rec Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if !rec.Redacted || !strings.Contains(rec.Command, redactionMarker) || rec.Digests["command"] == "" {
		t.Fatalf("redaction metadata missing: %+v", rec)
	}
	wantDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(command)))
	if rec.Digests["command"] != wantDigest {
		t.Errorf("command digest = %q, want %q", rec.Digests["command"], wantDigest)
	}
	if rec.Adapter != "claude-code" || rec.RequestedTool != "Bash" || rec.ContainmentState != "unknown" || rec.HookExitCode == nil || *rec.HookExitCode != 2 {
		t.Errorf("request metadata missing: %+v", rec)
	}
	if rec.Shell == nil || len(rec.Shell.Invocations) == 0 || !strings.Contains(rec.Shell.Invocations[0], redactionMarker) {
		t.Errorf("shell shadow was not sanitized: %+v", rec.Shell)
	}
}

func TestLogSanitizesCredentialFlagsAndURLs(t *testing.T) {
	root := t.TempDir()
	t.Setenv("ZTA_LOG", "")
	Log(root, &policy.Event{Action: policy.ActionExec, Command: "tool --password 'fixture-password'"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	Log(root, &policy.Event{Action: policy.ActionNetwork, URL: "https://example.test/api?api_key=fixture-api-key&ok=1"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	b, _ := os.ReadFile(filepath.Join(root, ".zta", "logs", "audit.jsonl"))
	for _, secret := range []string{"fixture-password", "fixture-api-key"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("audit output leaked %q: %s", secret, b)
		}
	}
}

func TestLogUsesRestrictedPermissions(t *testing.T) {
	root := t.TempDir()
	dest := filepath.Join(root, ".zta", "logs", "audit.jsonl")
	t.Setenv("ZTA_LOG", "")
	Log(root, &policy.Event{Action: policy.ActionExec, Command: "ls"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	fileInfo, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(filepath.Dir(dest))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("permissions file=%o dir=%o, want 600 and 700", fileInfo.Mode().Perm(), dirInfo.Mode().Perm())
	}

	if err := os.Chmod(dest, 0o644); err != nil {
		t.Fatal(err)
	}
	Log(root, &policy.Event{Action: policy.ActionExec, Command: "pwd"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
	fileInfo, _ = os.Stat(dest)
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("existing audit file mode = %o, want 600", fileInfo.Mode().Perm())
	}
}

func TestLogRejectsUnsafeDestinations(t *testing.T) {
	for _, kind := range []string{"symlink", "directory"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dest := filepath.Join(root, "audit.jsonl")
			t.Setenv("ZTA_LOG", dest)
			if kind == "symlink" {
				target := filepath.Join(root, "target")
				if err := os.WriteFile(target, []byte("unchanged"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, dest); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Mkdir(dest, 0o700); err != nil {
				t.Fatal(err)
			}
			Log(root, &policy.Event{Action: policy.ActionExec, Command: "ls"}, policy.Decision{Outcome: policy.OutcomeAllow}, Metadata{})
			if kind == "symlink" {
				b, _ := os.ReadFile(filepath.Join(root, "target"))
				if string(b) != "unchanged" {
					t.Fatalf("audit writer followed symlink: %q", b)
				}
			}
		})
	}
}
