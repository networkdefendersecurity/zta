package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// writeRepo materializes a minimal repo layout under a temp dir.
func writeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestEvaluate_ZtaWired(t *testing.T) {
	// A repo wired to enforce via `zta guard` (no legacy bash hooks) plus a
	// scoped subagent and an acceptable-use policy.
	root := writeRepo(t, map[string]string{
		".claude/settings.json": `{
			"permissions": {"deny": ["Read(**/.env)"], "ask": ["WebFetch"]},
			"hooks": {"PreToolUse": [
				{"matcher": "Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*", "hooks": [{"type":"command", "command": "zta guard --agent claude-code"}]}
			]}
		}`,
		".claude/agents/researcher.md": "---\ntools: Read, WebSearch\n---\nresearch agent",
		"CLAUDE.md":                    "# Acceptable use policy for agents",
	})

	res := Evaluate(root)
	// A zta-wired repo logs every gated decision, so the logging controls pass too.
	wantPass := []string{"IA-02", "AC-01", "AC-02", "OA-01", "OA-02", "IO-01", "IO-02", "IR-01", "GV-01", "GV-03"}
	for _, id := range wantPass {
		if got := res[id].Status; got != Pass {
			t.Errorf("%s = %s, want PASS (%s)", id, got, res[id].Detail)
		}
	}
	if res["AC-03"].Status != Manual {
		t.Errorf("AC-03 = %s, want MANUAL", res["AC-03"].Status)
	}
	if res["IA-01"].Status != NA {
		t.Errorf("IA-01 = %s, want N/A", res["IA-01"].Status)
	}
}

func TestEvaluate_BareRepo(t *testing.T) {
	// No config at all: every repo-scope control should fail.
	root := writeRepo(t, map[string]string{"README.md": "hi"})
	res := Evaluate(root)
	for _, c := range controls {
		if c.Scope != ScopeRepo {
			continue
		}
		if res[c.ID].Status == Pass {
			t.Errorf("%s = PASS on a bare repo, expected a non-pass status", c.ID)
		}
	}
}

func TestEvaluate_AgentsMDSatisfiesGV01(t *testing.T) {
	root := writeRepo(t, map[string]string{
		"AGENTS.md": "# Acceptable use policy for agents",
	})
	res := Evaluate(root)
	if got := res["GV-01"]; got.Status != Pass || got.Detail != "AGENTS.md documents acceptable use" {
		t.Errorf("GV-01 = %#v, want AGENTS.md PASS", got)
	}
}

func TestEvaluate_ZtaHookConfigurations(t *testing.T) {
	cases := []struct {
		name string
		path string
		body string
	}{
		{"claude-code", ".claude/settings.json", `{"hooks":{"PreToolUse":[{"matcher":"Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*","hooks":[{"type":"command","command":"zta guard --agent claude-code"}]}]}}`},
		{"codex", ".codex/hooks.json", `{"hooks":{"PreToolUse":[{"matcher":"Bash|apply_patch|mcp__.*","hooks":[{"type":"command","command":"zta guard --agent codex"}]}]}}`},
		{"cursor", ".cursor/hooks.json", `{"hooks":{"beforeShellExecution":[{"type":"command","command":"zta guard --agent cursor"}],"preToolUse":[{"type":"command","command":"zta guard --agent cursor"}],"beforeReadFile":[{"type":"command","command":"zta guard --agent cursor"}]}}`},
		{"copilot", ".github/hooks/zta.json", `{"hooks":{"preToolUse":[{"type":"command","command":"zta guard --agent copilot","bash":"zta guard --agent copilot","powershell":"zta guard --agent copilot"}]}}`},
	}
	wantPass := []string{"IA-02", "AC-01", "OA-01", "OA-02", "IO-02", "IR-01", "GV-03"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := writeRepo(t, map[string]string{tc.path: tc.body})
			res := Evaluate(root)
			for _, id := range wantPass {
				if got := res[id]; got.Status != Pass {
					t.Errorf("%s = %s, want PASS (%s)", id, got.Status, got.Detail)
				}
			}
		})
	}
}

func TestEvaluate_IgnoresInactiveCommandFields(t *testing.T) {
	root := writeRepo(t, map[string]string{
		".cursor/hooks.json": `{"metadata":{"command":"zta guard --agent cursor"},"hooks":{"afterFileEdit":[{"type":"command","command":"zta guard --agent cursor"}]}}`,
	})
	res := Evaluate(root)
	for _, id := range []string{"IA-02", "AC-01", "OA-01", "OA-02", "IO-02", "GV-03"} {
		if res[id].Status == Pass {
			t.Errorf("%s passed from an inactive command field", id)
		}
	}
}

func TestEvaluate_RejectsShellWrappedGuard(t *testing.T) {
	root := writeRepo(t, map[string]string{
		".claude/settings.json": `{"hooks":{"PreToolUse":[{"matcher":"Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*","hooks":[{"type":"command","command":"zta guard --agent claude-code || true"}]}]}}`,
	})
	if got := Evaluate(root)["GV-03"].Status; got == Pass {
		t.Fatal("shell-wrapped guard counted as active enforcement")
	}
}

func TestEvaluate_RejectsWrongGuardAgent(t *testing.T) {
	root := writeRepo(t, map[string]string{
		".cursor/hooks.json": `{"hooks":{"beforeShellExecution":[{"type":"command","command":"zta guard --agent nonexistent"}],"preToolUse":[{"type":"command","command":"zta guard --agent nonexistent"}],"beforeReadFile":[{"type":"command","command":"zta guard --agent nonexistent"}]}}`,
	})
	if got := Evaluate(root)["GV-03"].Status; got == Pass {
		t.Fatal("guard for an unknown agent counted as active enforcement")
	}
}

func TestEvaluate_UnscopedSubagentFails(t *testing.T) {
	root := writeRepo(t, map[string]string{
		".claude/settings.json":   `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"command":"zta guard"}]}]}}`,
		".claude/agents/loose.md": "---\nname: loose\n---\nno tools allowlist here",
	})
	if got := Evaluate(root)["AC-02"].Status; got != Fail {
		t.Errorf("AC-02 = %s, want FAIL for a subagent without a tools allowlist", got)
	}
}
