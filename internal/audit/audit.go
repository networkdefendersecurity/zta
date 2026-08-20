package audit

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// settings is the subset of .claude/settings.json the audit inspects.
type settings struct {
	Permissions struct {
		Deny []string `json:"deny"`
		Ask  []string `json:"ask"`
	} `json:"permissions"`
	Hooks map[string][]hookGroup `json:"hooks"`
}

type hookGroup struct {
	Matcher string    `json:"matcher"`
	Hooks   []hookCmd `json:"hooks"`
}

type hookCmd struct {
	Command string `json:"command"`
}

// hookEntry is a flattened (matcher, command) pair.
type hookEntry struct{ matcher, command string }

func (s *settings) entries(event string) []hookEntry {
	var out []hookEntry
	for _, g := range s.Hooks[event] {
		for _, h := range g.Hooks {
			out = append(out, hookEntry{g.Matcher, h.Command})
		}
	}
	return out
}

func (s *settings) commands(event string) []string {
	e := s.entries(event)
	out := make([]string, len(e))
	for i, x := range e {
		out[i] = x.command
	}
	return out
}

func (s *settings) allCommands() []string {
	var out []string
	for ev := range s.Hooks {
		out = append(out, s.commands(ev)...)
	}
	return out
}

// Evaluate scores every control for the repository at root.
func Evaluate(root string) map[string]Result {
	s := loadSettings(root)
	deny := s.Permissions.Deny
	ask := s.Permissions.Ask
	pre := s.commands("PreToolUse")
	all := s.allCommands()
	hookCommands := loadActiveHookCommands(root)
	all = append(all, hookCommands...)
	agents := subagents(root)

	res := map[string]Result{}

	// A command counts as a guard / file-guard / secret-scan if it invokes the
	// legacy bash hook OR routes through zta (whose single engine covers all of
	// them). A zta guard also records each gated decision.
	ztaWired := len(hookCommands) > 0
	guard := anyHas(pre, "zt-guard") || ztaWired
	fileGuard := anyHas(pre, "zt-file-guard") || ztaWired
	secretScan := anyHas(all, "zt-secret-scan") || ztaWired

	// IA-02 — credentials out of reach
	switch {
	case secretScan && fileGuard:
		res["IA-02"] = Result{Pass, "secret-scan + file-guard enforcement registered"}
	case secretScan || fileGuard:
		res["IA-02"] = Result{Partial, "only one of secret-scan / file-guard present"}
	default:
		res["IA-02"] = Result{Fail, "no secret-scan or file-guard enforcement"}
	}

	// AC-01 — deny-by-default. A zta guard is itself the deny-by-default
	// enforcement (it blocks dangerous actions regardless of the permission
	// list), so it satisfies AC-01 on its own; the legacy bash guard is paired
	// with a settings deny list.
	switch {
	case ztaWired:
		res["AC-01"] = Result{Pass, "zta guard enforces deny-by-default at the tool-call boundary"}
	case len(deny) > 0 && guard:
		res["AC-01"] = Result{Pass, fmt.Sprintf("%d deny rules + command guard", len(deny))}
	case len(deny) > 0 || guard:
		res["AC-01"] = Result{Partial, "deny list or command guard present, not both"}
	default:
		res["AC-01"] = Result{Fail, "no deny rules and no command guard"}
	}

	// AC-02 — least-privilege scoping per subagent
	switch {
	case len(agents) == 0:
		res["AC-02"] = Result{Partial, "no subagents defined to scope"}
	default:
		var unscoped []string
		for name, scoped := range agents {
			if !scoped {
				unscoped = append(unscoped, name)
			}
		}
		if len(unscoped) == 0 {
			res["AC-02"] = Result{Pass, fmt.Sprintf("all %d subagents have a tools allowlist", len(agents))}
		} else {
			res["AC-02"] = Result{Fail, "subagents missing tools allowlist: " + strings.Join(unscoped, ", ")}
		}
	}

	// AC-03 — isolation/sandbox (manual)
	if fileExists(filepath.Join(root, ".claude", "ISOLATION.md")) {
		res["AC-03"] = Result{Manual, "documented isolation note found; verify OS-level sandbox/egress"}
	} else {
		res["AC-03"] = Result{Manual, "verify OS-level sandbox/egress out-of-band (e.g. zta run + container)"}
	}

	// OA-01 — comprehensive logging. zta logs every gated decision by default;
	// the legacy pack used a wildcard logging hook.
	starLog := hasStarLog(s, "PreToolUse") || hasStarLog(s, "PostToolUse")
	switch {
	case ztaWired:
		res["OA-01"] = Result{Pass, "zta logs every gated decision (.zta/logs/audit.jsonl)"}
	case starLog:
		res["OA-01"] = Result{Pass, "logging hook on * matcher"}
	default:
		res["OA-01"] = Result{Fail, "no logging configured"}
	}

	// OA-02 — traceability (session/agent attribution in the log records).
	logSrc := readFile(root, ".claude", "hooks", "zt-log.sh")
	switch {
	case ztaWired:
		res["OA-02"] = Result{Pass, "zta log records carry session + agent attribution"}
	case starLog && strings.Contains(logSrc, "session") && strings.Contains(logSrc, "agent"):
		res["OA-02"] = Result{Pass, "log records carry session + agent attribution"}
	case starLog:
		res["OA-02"] = Result{Partial, "logging present but session/agent fields unconfirmed"}
	default:
		res["OA-02"] = Result{Fail, "no logging to trace"}
	}

	// IO-01 — untrusted input handling
	webGated := anyContains(append(append([]string{}, ask...), deny...), "WebFetch")
	_, hasResearcher := agents["researcher.md"]
	switch {
	case fileGuard && (webGated || hasResearcher):
		res["IO-01"] = Result{Pass, "file-guard + WebFetch gating / researcher scoping"}
	case fileGuard:
		res["IO-01"] = Result{Partial, "file-guard present; WebFetch not gated"}
	default:
		res["IO-01"] = Result{Fail, "no untrusted-input controls"}
	}

	// IO-02 — output filtering
	if secretScan {
		res["IO-02"] = Result{Pass, "secret-scan enforcement on writes"}
	} else {
		res["IO-02"] = Result{Fail, "no secret-scan enforcement"}
	}

	// IR-01 — config integrity
	fg := readFile(root, ".claude", "hooks", "zt-file-guard.sh")
	protected := strings.Contains(fg, ".claude") || anyContains(deny, ".claude") || ztaWired
	if ztaWired || (fileExists(filepath.Join(root, ".claude", "settings.json")) && protected) {
		res["IR-01"] = Result{Pass, "policy present and write-protected from the agent"}
	} else {
		res["IR-01"] = Result{Partial, "policy present but not write-protected"}
	}

	// GV-01 — acceptable use. Accept the shared AGENTS.md convention and the
	// Claude-specific CLAUDE.md convention. A repository can use either file.
	acceptableUseFile := ""
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		content := strings.ToLower(readFile(root, name))
		if content != "" && (strings.Contains(content, "acceptable use") || strings.Contains(content, "policy")) {
			acceptableUseFile = name
			break
		}
	}
	if acceptableUseFile != "" {
		res["GV-01"] = Result{Pass, acceptableUseFile + " documents acceptable use"}
	} else {
		res["GV-01"] = Result{Fail, "no acceptable-use policy in AGENTS.md or CLAUDE.md"}
	}

	// GV-03 — enforcement installed / gate present
	hooksOnDisk, _ := filepath.Glob(filepath.Join(root, ".claude", "hooks", "*.sh"))
	legacyEnforcement := fileExists(filepath.Join(root, ".claude", "settings.json")) && len(hooksOnDisk) > 0
	if ztaWired || legacyEnforcement {
		res["GV-03"] = Result{Pass, "enforcement present; audit gating the build"}
	} else {
		res["GV-03"] = Result{Fail, "no enforcement wired up"}
	}

	// Remaining controls are not assessed at repo scope.
	for _, c := range controls {
		if _, ok := res[c.ID]; !ok {
			res[c.ID] = Result{NA, ""}
		}
	}
	return res
}

// loadActiveHookCommands accepts only complete blocking hook configurations.
// Command-like fields elsewhere in a config do not prove enforcement exists.
func loadActiveHookCommands(root string) []string {
	var commands []string
	commands = append(commands, claudeStyleHook(
		readHookObject(root, filepath.Join(".claude", "settings.json")),
		"Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*", "claude-code")...)
	commands = append(commands, claudeStyleHook(
		readHookObject(root, filepath.Join(".codex", "hooks.json")),
		"Bash|apply_patch|mcp__.*", "codex")...)
	commands = append(commands, eventHooks(
		readHookObject(root, filepath.Join(".cursor", "hooks.json")),
		[]string{"beforeShellExecution", "preToolUse", "beforeReadFile"}, "cursor", false)...)
	commands = append(commands, eventHooks(
		readHookObject(root, filepath.Join(".github", "hooks", "zta.json")),
		[]string{"preToolUse"}, "copilot", true)...)
	return commands
}

func readHookObject(root, rel string) map[string]any {
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		return nil
	}
	var cfg map[string]any
	if json.Unmarshal(b, &cfg) != nil {
		return nil
	}
	return cfg
}

func claudeStyleHook(cfg map[string]any, matcher, agent string) []string {
	hooks, _ := cfg["hooks"].(map[string]any)
	groups, _ := hooks["PreToolUse"].([]any)
	for _, value := range groups {
		group, _ := value.(map[string]any)
		if group["matcher"] != matcher {
			continue
		}
		entries, _ := group["hooks"].([]any)
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			command, _ := entry["command"].(string)
			if entry["type"] == "command" && isZtaGuardCommand(command, agent) {
				return []string{command}
			}
		}
	}
	return nil
}

func eventHooks(cfg map[string]any, events []string, agent string, copilot bool) []string {
	hooks, _ := cfg["hooks"].(map[string]any)
	var commands []string
	for _, event := range events {
		entries, _ := hooks[event].([]any)
		var eventCommands []string
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			if entry["type"] != "command" {
				continue
			}
			command, _ := entry["command"].(string)
			if copilot {
				bash, _ := entry["bash"].(string)
				powershell, _ := entry["powershell"].(string)
				if command == bash && command == powershell && isZtaGuardCommand(command, agent) {
					eventCommands = append(eventCommands, command)
				}
			} else if isZtaGuardCommand(command, agent) {
				eventCommands = append(eventCommands, command)
			}
		}
		if len(eventCommands) == 0 {
			return nil
		}
		commands = append(commands, eventCommands...)
	}
	return commands
}

func isZtaGuardCommand(command, expectedAgent string) bool {
	if strings.ContainsAny(command, ";&|<>()`$\n\r") {
		return false
	}
	fields := strings.Fields(command)
	if len(fields) < 4 || fields[0] != "zta" || fields[1] != "guard" || (len(fields)-2)%2 != 0 {
		return false
	}
	agentCount := 0
	for i := 2; i < len(fields); i += 2 {
		switch fields[i] {
		case "--agent":
			agentCount++
			if fields[i+1] != expectedAgent {
				return false
			}
		case "--root", "--policy", "--project-policy-root", "--ask":
		default:
			return false
		}
		if fields[i+1] == "" {
			return false
		}
	}
	return agentCount == 1
}

func hasStarLog(s *settings, event string) bool {
	for _, e := range s.entries(event) {
		if e.matcher == "*" && strings.Contains(e.command, "zt-log") {
			return true
		}
	}
	return false
}

func loadSettings(root string) *settings {
	s := &settings{}
	b, err := os.ReadFile(filepath.Join(root, ".claude", "settings.json"))
	if err != nil {
		return s // empty settings: repo-scope checks naturally fail
	}
	_ = json.Unmarshal(b, s) // tolerate malformed config; treat as empty
	return s
}

// subagents maps each .claude/agents/*.md filename to whether it declares a
// bounded tools: allowlist in its frontmatter.
func subagents(root string) map[string]bool {
	out := map[string]bool{}
	files, _ := filepath.Glob(filepath.Join(root, ".claude", "agents", "*.md"))
	fm := regexp.MustCompile(`(?sm)^---\s*$(.*?)^---\s*$`)
	tools := regexp.MustCompile(`(?m)^\s*tools\s*:\s*(.+)$`)
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		scoped := false
		if m := fm.FindSubmatch(b); m != nil {
			if t := tools.FindSubmatch(m[1]); t != nil && strings.TrimSpace(string(t[1])) != "" {
				scoped = true
			}
		}
		out[filepath.Base(p)] = scoped
	}
	return out
}

func anyHas(cmds []string, needles ...string) bool {
	for _, c := range cmds {
		for _, n := range needles {
			if strings.Contains(c, n) {
				return true
			}
		}
	}
	return false
}

func anyContains(xs []string, needle string) bool {
	for _, x := range xs {
		if strings.Contains(x, needle) {
			return true
		}
	}
	return false
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func readFile(root string, parts ...string) string {
	b, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
	if err != nil {
		return ""
	}
	return string(b)
}

// Counts tallies results by status.
type Counts struct{ Pass, Fail, Partial, Manual, NA int }

func tally(res map[string]Result) Counts {
	var c Counts
	for _, r := range res {
		switch r.Status {
		case Pass:
			c.Pass++
		case Fail:
			c.Fail++
		case Partial:
			c.Partial++
		case Manual:
			c.Manual++
		case NA:
			c.NA++
		}
	}
	return c
}

var color = map[Status]string{
	Pass: "\033[32m", Fail: "\033[31m", Partial: "\033[33m",
	Manual: "\033[36m", NA: "\033[90m",
}

const reset = "\033[0m"

// Run evaluates root, renders the scorecard to w, and returns the process exit
// code (1 on any FAIL, or any PARTIAL when strict).
func Run(w io.Writer, root string, strict, useColor bool) int {
	res := Evaluate(root)
	abs, _ := filepath.Abs(root)

	fmt.Fprintln(w)
	fmt.Fprintln(w, "  Zero-Trust Agent Posture Audit  —  repo scope")
	fmt.Fprintln(w, "  root: "+abs)
	fmt.Fprintln(w, "  "+strings.Repeat("-", 72))
	fmt.Fprintf(w, "  %-6s %-8s %-22s %s\n", "ID", "STATUS", "DOMAIN", "CONTROL")
	fmt.Fprintln(w, "  "+strings.Repeat("-", 72))

	for _, c := range controls {
		r := res[c.ID]
		status := fmt.Sprintf("%-8s", r.Status)
		if useColor {
			status = color[r.Status] + status + reset
		}
		fmt.Fprintf(w, "  %-6s %s %-22.22s %s\n", c.ID, status, c.Domain, c.Name)
		if r.Detail != "" && (r.Status == Fail || r.Status == Partial || r.Status == Manual) {
			fmt.Fprintf(w, "  %-6s %-8s %-22s   -> %s\n", "", "", "", r.Detail)
		}
	}

	cnt := tally(res)
	fmt.Fprintln(w, "  "+strings.Repeat("-", 72))
	fmt.Fprintf(w, "  %d pass · %d fail · %d partial · %d manual · %d n/a\n",
		cnt.Pass, cnt.Fail, cnt.Partial, cnt.Manual, cnt.NA)

	failed := cnt.Fail > 0 || (strict && cnt.Partial > 0)
	verdict := "FOUNDATION MET (repo scope)"
	switch {
	case failed:
		verdict = "FOUNDATION NOT MET"
	case cnt.Partial > 0:
		verdict = "FOUNDATION PARTIAL (repo scope)"
	}
	fmt.Fprintf(w, "  verdict: %s\n\n", verdict)

	if failed {
		return 1
	}
	return 0
}
