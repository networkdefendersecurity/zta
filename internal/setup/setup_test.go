package setup

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

func TestInit_FreshRepo(t *testing.T) {
	dir := t.TempDir()
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}

	// settings.json wired with a zta guard PreToolUse hook
	cfg := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
	if !wiredHasGuard(cfg) {
		t.Fatalf("settings.json not wired with zta guard: %v", cfg)
	}
	// AGENTS.md scaffolded without a duplicate legacy policy.
	if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); err != nil {
		t.Fatalf("AGENTS.md not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "CLAUDE.md")); !os.IsNotExist(err) {
		t.Fatalf("CLAUDE.md unexpectedly created: %v", err)
	}
}

func TestInit_Idempotent(t *testing.T) {
	dir := t.TempDir()
	first, _ := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
	if err := first.Apply(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, ".claude", "settings.json"))
	policyBefore, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md"))

	// second run should skip and write nothing new
	second, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Apply(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, ".claude", "settings.json"))
	policyAfter, _ := os.ReadFile(filepath.Join(dir, "AGENTS.md"))
	if string(before) != string(after) {
		t.Fatal("settings.json changed on a second init (not idempotent)")
	}
	if string(policyBefore) != string(policyAfter) {
		t.Fatal("AGENTS.md changed on a second init (not idempotent)")
	}
	if !hasSkip(second.Changes, ".claude/settings.json") {
		t.Errorf("second run did not skip the settings.json wiring: %+v", second.Changes)
	}
}

func TestInit_PreservesExistingAgentPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "AGENTS.md")
	const content = "# Project policy\n"
	mustWrite(t, path, content)

	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("AGENTS.md was overwritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "CLAUDE.md")); !os.IsNotExist(err) {
		t.Fatalf("CLAUDE.md unexpectedly created: %v", err)
	}
}

func TestInit_PreservesLegacyClaudePolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "CLAUDE.md")
	const content = "# Legacy project policy\n"
	mustWrite(t, path, content)

	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != content {
		t.Fatalf("CLAUDE.md was overwritten: %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "AGENTS.md")); !os.IsNotExist(err) {
		t.Fatalf("AGENTS.md unexpectedly created: %v", err)
	}
}

func TestInit_PreservesExistingConfig(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, ".claude", "settings.json"), `{
		"permissions": {"deny": ["Read(**/.env)"]},
		"hooks": {"PreToolUse": [
			{"matcher": "*", "hooks": [{"type": "command", "command": "bash .claude/hooks/zt-log.sh"}]}
		]}
	}`)

	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}

	cfg := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
	// existing permissions preserved
	perms, _ := cfg["permissions"].(map[string]any)
	if perms == nil || perms["deny"] == nil {
		t.Errorf("existing permissions.deny was dropped: %v", cfg)
	}
	// existing logging hook preserved AND zta guard added
	hooks, _ := cfg["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)
	if len(pre) != 2 {
		t.Fatalf("expected 2 PreToolUse groups (existing + zta), got %d", len(pre))
	}
	if !wiredHasGuard(cfg) {
		t.Error("zta guard hook not added alongside existing hook")
	}
}

func TestInit_PolicyScaffoldIsValid(t *testing.T) {
	dir := t.TempDir()
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	// the scaffolded policy must load cleanly through the real loader
	if _, err := policy.Load(filepath.Join(dir, "zta.json"), false); err != nil {
		t.Fatalf("scaffolded zta.json does not load: %v", err)
	}
	commands := guardCommands(readJSON(t, filepath.Join(dir, ".claude", "settings.json")))
	if len(commands) != 1 {
		t.Fatalf("guard commands = %v, want one", commands)
	}
	assertProjectPolicyCommand(t, commands[0], "claude-code", dir)
}

func TestInit_PolicyActivatesEveryHookableAgent(t *testing.T) {
	for _, tc := range []struct{ agent, config string }{
		{"claude-code", ".claude/settings.json"},
		{"codex", ".codex/hooks.json"},
		{"cursor", ".cursor/hooks.json"},
		{"copilot", ".github/hooks/zta.json"},
	} {
		t.Run(tc.agent, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "repo with $ shell chars")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			plan, err := BuildPlan(Options{Dir: dir, Agent: tc.agent, Policy: true})
			if err != nil {
				t.Fatal(err)
			}
			if err := plan.Apply(); err != nil {
				t.Fatal(err)
			}
			commands := guardCommands(readJSON(t, filepath.Join(dir, tc.config)))
			if len(commands) == 0 {
				t.Fatal("no generated guard commands")
			}
			for _, command := range commands {
				assertProjectPolicyCommand(t, command, tc.agent, dir)
			}
		})
	}
}

func TestInit_PolicyUpgradesOwnedHookWithoutForce(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"zta guard --agent claude-code"},{"type":"command","command":"audit-helper"}]}]}}`)
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	commands := guardCommands(readJSON(t, filepath.Join(dir, ".claude", "settings.json")))
	foundOther := false
	foundPolicy := false
	for _, command := range commands {
		if command == "audit-helper" {
			foundOther = true
		}
		if strings.Contains(command, "--project-policy-root") {
			foundPolicy = true
		}
	}
	if !foundOther || !foundPolicy {
		t.Fatalf("upgrade did not preserve unrelated hook and activate policy: %v", commands)
	}
}

func TestInit_PolicyRejectsCustomizedHookWithoutForce(t *testing.T) {
	for _, withPolicy := range []bool{false, true} {
		t.Run(fmt.Sprintf("policy=%v", withPolicy), func(t *testing.T) {
			dir := t.TempDir()
			mustWrite(t, filepath.Join(dir, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"zta guard --agent claude-code --ask deny"}]}]}}`)
			if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: withPolicy}); err == nil {
				t.Fatal("customized guard was replaced without --force")
			}
		})
	}
}

func TestInit_PreservesMixedCopilotShellCommands(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, ".github", "hooks", "zta.json"), `{"hooks":{"preToolUse":[{"type":"command","command":"zta guard --agent copilot","bash":"custom-wrapper","powershell":"zta guard --agent copilot"}]}}`)
	if _, err := BuildPlan(Options{Dir: dir, Agent: "copilot"}); err == nil {
		t.Fatal("mixed Copilot shell commands were replaced without --force")
	}
}

func TestInit_DormantCommandDoesNotActivatePolicy(t *testing.T) {
	dir := t.TempDir()
	root, err := canonicalProjectRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(root))
	mustWrite(t, filepath.Join(dir, "zta.json"), `{}`)
	mustWrite(t, filepath.Join(dir, ".cursor", "hooks.json"), `{"metadata":{"command":"`+guardCmd("cursor", token)+`"}}`)
	plan, err := BuildPlan(Options{Dir: dir, Agent: "cursor"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	cfg := readJSON(t, filepath.Join(dir, ".cursor", "hooks.json"))
	commands := eventGuardCommands(cfg, []string{"beforeShellExecution", "preToolUse", "beforeReadFile"})
	for _, command := range commands {
		if strings.Contains(command, "--project-policy-root") {
			t.Fatalf("dormant command activated project policy: %q", command)
		}
	}
}

func TestInit_ForcePreservesProjectPolicyActivation(t *testing.T) {
	dir := t.TempDir()
	first, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Apply(); err != nil {
		t.Fatal(err)
	}
	second, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Apply(); err != nil {
		t.Fatal(err)
	}
	commands := guardCommands(readJSON(t, filepath.Join(dir, ".claude", "settings.json")))
	if len(commands) != 1 || !strings.Contains(commands[0], "--project-policy-root") {
		t.Fatalf("force downgraded active policy hook: %v", commands)
	}
}

func TestInit_WithoutPolicyDoesNotActivateStrayPolicy(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "zta.json"), `{}`)
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	commands := guardCommands(readJSON(t, filepath.Join(dir, ".claude", "settings.json")))
	if len(commands) != 1 || strings.Contains(commands[0], "--project-policy-root") {
		t.Fatalf("plain init activated stray policy: %v", commands)
	}
}

func TestInit_PolicyValidatesExistingTarget(t *testing.T) {
	t.Run("malformed", func(t *testing.T) {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, "zta.json"), `{`)
		if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true}); err == nil {
			t.Fatal("malformed existing policy accepted")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target.json")
		mustWrite(t, target, `{}`)
		mustSymlink(t, target, filepath.Join(dir, "zta.json"))
		if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true, Force: true}); err == nil {
			t.Fatal("symlink policy accepted under --force")
		}
	})
	t.Run("hard link", func(t *testing.T) {
		dir := t.TempDir()
		policyPath := filepath.Join(dir, "zta.json")
		mustWrite(t, policyPath, `{}`)
		if err := os.Link(policyPath, filepath.Join(dir, "policy-alias.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true}); err == nil {
			t.Fatal("hard-linked policy accepted")
		}
	})
}

func TestInit_RepairsPartialHookCoverage(t *testing.T) {
	t.Run("Claude matcher", func(t *testing.T) {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"command":"zta guard --agent claude-code"}]}]}}`)
		plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Apply(); err != nil {
			t.Fatal(err)
		}
		cfg := readJSON(t, filepath.Join(dir, ".claude", "settings.json"))
		if !claudeStyleComplete(cfg, "Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*", guardCmd("claude-code", "")) {
			t.Fatal("partial Claude matcher was not repaired")
		}
	})

	t.Run("Cursor events", func(t *testing.T) {
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, ".cursor", "hooks.json"), `{"hooks":{"beforeShellExecution":[{"command":"zta guard --agent cursor"}]}}`)
		plan, err := BuildPlan(Options{Dir: dir, Agent: "cursor"})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Apply(); err != nil {
			t.Fatal(err)
		}
		cfg := readJSON(t, filepath.Join(dir, ".cursor", "hooks.json"))
		if !eventHooksComplete(cfg, []string{"beforeShellExecution", "preToolUse", "beforeReadFile"}, "cursor", guardCmd("cursor", "")) {
			t.Fatal("partial Cursor event set was not repaired")
		}
	})
}

func TestInit_RejectsSymlinkWriteTargets(t *testing.T) {
	t.Run("dangling AGENTS policy is rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "outside.md")
		mustSymlink(t, target, filepath.Join(dir, "AGENTS.md"))
		if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"}); err == nil {
			t.Fatal("dangling AGENTS.md symlink accepted")
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Fatalf("dangling policy symlink target was written: %v", err)
		}
	})

	t.Run("hook parent symlink", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		mustSymlink(t, outside, filepath.Join(dir, ".claude"))
		plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"})
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Apply(); err == nil {
			t.Fatal("setup wrote through a symlinked hook directory")
		}
	})

	t.Run("gitignore symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "outside-ignore")
		mustWrite(t, target, "keep\n")
		mustSymlink(t, target, filepath.Join(dir, ".gitignore"))
		if _, err := BuildPlan(Options{Dir: dir, Agent: "claude-code"}); err == nil {
			t.Fatal("symlinked .gitignore accepted")
		}
	})
}

func TestWriteRootFileReplacesFinalSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "zta.json")
	mustWrite(t, target, "protected\n")
	link := filepath.Join(dir, "settings.json")
	mustSymlink(t, "zta.json", link)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := writeRootFile(root, "settings.json", []byte("new settings\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	protected, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(protected) != "protected\n" {
		t.Fatalf("final symlink was followed and changed protected file: %q", protected)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("final symlink was not replaced")
	}
}

func TestApplyPreservesExistingFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not apply Unix permission bits")
	}
	dir := t.TempDir()
	configPath := filepath.Join(dir, ".claude", "settings.json")
	mustWrite(t, configPath, `{}`)
	if err := os.Chmod(configPath, 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("config mode = %o, want 600", got)
	}
}

func TestApplyOrdersRootPolicyBeforeCopilotHook(t *testing.T) {
	dir := t.TempDir()
	plan, err := BuildPlan(Options{Dir: dir, Agent: "copilot", Policy: true})
	if err != nil {
		t.Fatal(err)
	}
	paths := plan.orderedWritePaths()
	if len(paths) == 0 || paths[0] != filepath.Join(dir, "zta.json") {
		t.Fatalf("first write = %v, want root zta.json", paths)
	}
}

func TestApplyPreflightPreservesPolicyOnFailure(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "zta.json")
	const original = `{"structural":"off"}`
	mustWrite(t, policyPath, original)
	plan, err := BuildPlan(Options{Dir: dir, Agent: "claude-code", Policy: true, Force: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".claude"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err == nil {
		t.Fatal("Apply succeeded with an invalid hook parent")
	}
	got, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != original {
		t.Fatalf("policy changed despite failed preflight: %q", got)
	}
}

func TestInit_PartialRepairPreservesProjectPolicy(t *testing.T) {
	dir := t.TempDir()
	root, err := canonicalProjectRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(root))
	command := guardCmd("cursor", token)
	mustWrite(t, filepath.Join(dir, ".cursor", "hooks.json"), `{"hooks":{"beforeShellExecution":[{"type":"command","command":"`+command+`"}]}}`)
	plan, err := BuildPlan(Options{Dir: dir, Agent: "cursor"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}
	cfg := readJSON(t, filepath.Join(dir, ".cursor", "hooks.json"))
	if !eventHooksComplete(cfg, []string{"beforeShellExecution", "preToolUse", "beforeReadFile"}, "cursor", command) {
		t.Fatal("partial repair downgraded or failed to complete project-policy hooks")
	}
}

func TestInit_UnsupportedAgentGuidance(t *testing.T) {
	dir := t.TempDir()
	plan, err := BuildPlan(Options{Dir: dir, Agent: "windsurf"})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Notes) == 0 {
		t.Fatal("expected guidance for a non-hookable agent")
	}
	if note := strings.Join(plan.Notes, "\n"); strings.Contains(note, "zta run") || strings.Contains(note, "sandbox tier") || !strings.Contains(note, "no enforceable native hook integration") {
		t.Fatalf("unsafe Windsurf guidance: %q", note)
	}
	for _, f := range []string{".claude/settings.json", ".cursor/hooks.json", ".codex/hooks.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("windsurf init should not write %s", f)
		}
	}
}

func TestInit_HookableAgents(t *testing.T) {
	cases := []struct{ agent, cfg string }{
		{"codex", ".codex/hooks.json"},
		{"cursor", ".cursor/hooks.json"},
		{"copilot", ".github/hooks/zta.json"},
	}
	for _, tc := range cases {
		t.Run(tc.agent, func(t *testing.T) {
			dir := t.TempDir()
			plan, err := BuildPlan(Options{Dir: dir, Agent: tc.agent})
			if err != nil {
				t.Fatal(err)
			}
			if err := plan.Apply(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, tc.cfg)
			if !containsZtaGuard(readJSON(t, path)) {
				t.Fatalf("%s: %s missing a zta guard command", tc.agent, tc.cfg)
			}
			before, _ := os.ReadFile(path)
			if !strings.Contains(string(before), "--agent "+tc.agent) {
				t.Errorf("%s: command does not target the agent: %s", tc.agent, before)
			}
			// idempotent
			second, _ := BuildPlan(Options{Dir: dir, Agent: tc.agent})
			if err := second.Apply(); err != nil {
				t.Fatal(err)
			}
			after, _ := os.ReadFile(path)
			if string(before) != string(after) {
				t.Errorf("%s: init not idempotent", tc.agent)
			}
		})
	}
}

func TestInit_CopilotCrossShell(t *testing.T) {
	dir := t.TempDir()
	plan, err := BuildPlan(Options{Dir: dir, Agent: "copilot"})
	if err != nil {
		t.Fatal(err)
	}
	if err := plan.Apply(); err != nil {
		t.Fatal(err)
	}

	cfg := readJSON(t, filepath.Join(dir, ".github", "hooks", "zta.json"))
	hooks, _ := cfg["hooks"].(map[string]any)
	pre, _ := hooks["preToolUse"].([]any)
	if len(pre) != 1 {
		t.Fatalf("expected 1 preToolUse entry, got %d: %v", len(pre), pre)
	}
	entry, _ := pre[0].(map[string]any)
	// Copilot's local CLI is keyed by shell; "command" is only a confirmed
	// fallback in the Linux cloud sandbox. Set all three to the guard command.
	const want = "zta guard --agent copilot"
	for _, k := range []string{"bash", "powershell", "command"} {
		if got, _ := entry[k].(string); got != want {
			t.Errorf("copilot hook %q = %q, want %q", k, got, want)
		}
	}

	// the extra keys must not break idempotency (detection keys off "command")
	before, _ := os.ReadFile(filepath.Join(dir, ".github", "hooks", "zta.json"))
	second, _ := BuildPlan(Options{Dir: dir, Agent: "copilot"})
	if err := second.Apply(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, ".github", "hooks", "zta.json"))
	if string(before) != string(after) {
		t.Error("copilot init not idempotent with cross-shell keys")
	}
}

// helpers

func readJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("invalid JSON at %s: %v", path, err)
	}
	return m
}

func wiredHasGuard(cfg map[string]any) bool {
	return containsZtaGuard(cfg)
}

func hasSkip(changes []Change, suffix string) bool {
	for _, c := range changes {
		if c.Action == "skip" && filepath.Base(c.Path) == filepath.Base(suffix) {
			return true
		}
	}
	return false
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink creation is unavailable: %v", err)
		}
		t.Fatal(err)
	}
}

func guardCommands(cfg map[string]any) []string {
	var commands []string
	collectGuardCommands(cfg, &commands)
	return commands
}

func assertProjectPolicyCommand(t *testing.T, command, agent, wantRoot string) {
	t.Helper()
	kind, token := generatedGuardKind(command, agent)
	if kind != "project" {
		t.Fatalf("command %q is not a generated project-policy hook", command)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := filepath.EvalSymlinks(wantRoot)
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != canonical {
		t.Errorf("encoded root = %q, want %q", decoded, canonical)
	}
}
