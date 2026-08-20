// Package setup implements `zta init`: it wires zta enforcement into a repo for
// a given coding agent, scaffolds the supporting policy docs, and reports what
// it changed. It is idempotent and supports a dry run so users can preview
// changes before anything is written.
package setup

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// Options configures an init run.
type Options struct {
	Dir    string // target repo (default ".")
	Agent  string // agent to wire (default "claude-code")
	Policy bool   // also scaffold zta.json
	Force  bool   // overwrite existing zta wiring / scaffolds
}

// Change describes one planned file modification.
type Change struct {
	Path   string // file path, repo-relative for display
	Action string // "create", "update", or "skip"
	Detail string
}

// Plan is the set of changes an init run would make, plus any guidance notes.
type Plan struct {
	Changes []Change
	Notes   []string

	writes map[string][]byte // absolute path -> content to write on Apply
	root   string
}

type fileSnapshot struct {
	data   []byte
	exists bool
	mode   os.FileMode
}

// sandboxOnly agents have no enforceable pre-tool-call hook; they are guided to
// the sandbox tier instead. (Cursor, Codex, and Copilot gained blocking hooks in
// 2025–2026 and are wired directly; Windsurf has no documented blocking hook.)
var sandboxOnly = map[string]string{
	"windsurf": "Windsurf",
}

// BuildPlan computes the changes for an init run without writing anything.
func BuildPlan(opts Options) (*Plan, error) {
	if opts.Dir == "" {
		opts.Dir = "."
	}
	if opts.Agent == "" {
		opts.Agent = "claude-code"
	}
	root, err := canonicalProjectRoot(opts.Dir)
	if err != nil {
		return nil, err
	}
	opts.Dir = root
	p := &Plan{writes: map[string][]byte{}, root: root}

	dir := root
	projectPolicyToken := ""
	if opts.Policy {
		projectPolicyToken = base64.RawURLEncoding.EncodeToString([]byte(root))
		if err := p.scaffoldPolicy(opts); err != nil {
			return nil, err
		}
	}
	switch opts.Agent {
	case "claude-code":
		// Claude Code: PreToolUse hooks in .claude/settings.json.
		if err := p.wireClaudeStyle(filepath.Join(dir, ".claude", "settings.json"), "claude-code", "Bash|Read|Edit|Write|NotebookEdit|WebFetch|mcp__.*", projectPolicyToken, opts); err != nil {
			return nil, err
		}
	case "codex":
		// Codex: Claude-compatible PreToolUse hooks in .codex/hooks.json.
		if err := p.wireClaudeStyle(filepath.Join(dir, ".codex", "hooks.json"), "codex", "Bash|apply_patch|mcp__.*", projectPolicyToken, opts); err != nil {
			return nil, err
		}
		p.Notes = append(p.Notes, verifyNote("Codex"))
	case "cursor":
		// Cursor: per-event hooks in .cursor/hooks.json.
		if err := p.wireEventHooks(filepath.Join(dir, ".cursor", "hooks.json"), "cursor", []string{"beforeShellExecution", "preToolUse", "beforeReadFile"}, projectPolicyToken, opts); err != nil {
			return nil, err
		}
		p.Notes = append(p.Notes, verifyNote("Cursor"))
	case "copilot":
		// Copilot CLI: preToolUse hook in .github/hooks/zta.json.
		if err := p.wireEventHooks(filepath.Join(dir, ".github", "hooks", "zta.json"), "copilot", []string{"preToolUse"}, projectPolicyToken, opts); err != nil {
			return nil, err
		}
		p.Notes = append(p.Notes, verifyNote("Copilot"))
	default:
		if label, ok := sandboxOnly[opts.Agent]; ok {
			policyArg := ""
			if projectPolicyToken != "" {
				policyArg = " --project-policy-root " + projectPolicyToken
			}
			p.Notes = append(p.Notes, fmt.Sprintf(
				"%s has no enforceable pre-tool-call hook. Run it under the sandbox tier:\n    zta run%s -- %s",
				label, policyArg, opts.Agent))
		} else {
			return nil, fmt.Errorf("unknown agent %q (known: claude-code, codex, cursor, copilot, windsurf)", opts.Agent)
		}
	}

	if err := p.scaffoldAgentPolicy(opts); err != nil {
		return nil, err
	}
	if err := p.scaffoldGitignore(opts); err != nil {
		return nil, err
	}
	return p, nil
}

func canonicalProjectRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve project root: %w", err)
	}
	root, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve project root symlinks: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("inspect project root: %w", err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("project root is not a directory: %s", root)
	}
	return filepath.Clean(root), nil
}

// Apply writes the planned changes to disk.
func (p *Plan) Apply() error {
	root, err := os.OpenRoot(p.root)
	if err != nil {
		return err
	}
	defer root.Close()
	paths := p.orderedWritePaths()
	snapshots := make(map[string]fileSnapshot, len(paths))
	for _, path := range paths {
		if err := safeSetupTarget(p.root, path); err != nil {
			return err
		}
		rel, err := filepath.Rel(p.root, path)
		if err != nil {
			return err
		}
		data, err := root.ReadFile(rel)
		if err == nil {
			info, statErr := root.Stat(rel)
			if statErr != nil {
				return statErr
			}
			snapshots[rel] = fileSnapshot{data: data, exists: true, mode: info.Mode().Perm()}
		} else if os.IsNotExist(err) {
			snapshots[rel] = fileSnapshot{}
		} else {
			return err
		}
	}
	var applied []string
	for _, path := range paths {
		rel, _ := filepath.Rel(p.root, path)
		if err := root.MkdirAll(filepath.Dir(rel), 0o755); err != nil {
			return errors.Join(err, rollbackWrites(root, applied, snapshots))
		}
		mode := os.FileMode(0o644)
		if snapshot := snapshots[rel]; snapshot.exists {
			mode = snapshot.mode
		}
		if err := writeRootFile(root, rel, p.writes[path], mode); err != nil {
			return errors.Join(err, rollbackWrites(root, applied, snapshots))
		}
		applied = append(applied, rel)
	}
	return nil
}

func (p *Plan) orderedWritePaths() []string {
	paths := make([]string, 0, len(p.writes))
	for path := range p.writes {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	policyPath := filepath.Join(p.root, "zta.json")
	sort.SliceStable(paths, func(i, j int) bool {
		return paths[i] == policyPath && paths[j] != policyPath
	})
	return paths
}

func rollbackWrites(root *os.Root, applied []string, snapshots map[string]fileSnapshot) error {
	var rollbackErr error
	for i := len(applied) - 1; i >= 0; i-- {
		name := applied[i]
		snapshot := snapshots[name]
		var err error
		if snapshot.exists {
			err = writeRootFile(root, name, snapshot.data, snapshot.mode)
		} else {
			err = root.Remove(name)
			if os.IsNotExist(err) {
				err = nil
			}
		}
		rollbackErr = errors.Join(rollbackErr, err)
	}
	return rollbackErr
}

func writeRootFile(root *os.Root, name string, data []byte, mode os.FileMode) error {
	parent := filepath.Dir(name)
	var tempName string
	var file *os.File
	for attempts := 0; attempts < 10; attempts++ {
		random := make([]byte, 12)
		if _, err := rand.Read(random); err != nil {
			return fmt.Errorf("generate setup temporary name: %w", err)
		}
		tempName = filepath.Join(parent, ".zta-write-"+base64.RawURLEncoding.EncodeToString(random))
		var err error
		file, err = root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return err
		}
	}
	if file == nil {
		return errors.New("could not create a unique setup temporary file")
	}
	removeTemp := true
	defer func() {
		if removeTemp {
			_ = root.Remove(tempName)
		}
	}()
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := root.Rename(tempName, name); err != nil {
		return err
	}
	removeTemp = false
	return nil
}

func safeSetupTarget(root, path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve setup target: %w", err)
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("setup target escapes project root: %s", path)
	}
	cur := root
	for _, part := range strings.Split(filepath.Dir(rel), string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return fmt.Errorf("inspect setup target parent %s: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("setup target parent must be a real directory: %s", cur)
		}
	}
	if info, err := os.Lstat(abs); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("setup target must be a regular file: %s", abs)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect setup target %s: %w", abs, err)
	}
	return nil
}

// wireClaudeStyle merges a `zta guard` PreToolUse hook into a Claude-Code-style
// config (Claude Code's settings.json or Codex's hooks.json), preserving any
// existing configuration. Groups have the shape {matcher, hooks:[{type,command}]}.
func (p *Plan) wireClaudeStyle(path, agent, matcher, projectPolicyToken string, opts Options) error {
	cfg, existed, err := loadJSONObject(path)
	if err != nil {
		return err
	}
	desired := guardCmd(agent, projectPolicyToken)
	state := inspectGuardState(claudeStyleGuardCommands(cfg), agent, desired, p.root)
	if state.custom && !opts.Force {
		return fmt.Errorf("%s contains a customized zta guard; use --force to replace it", path)
	}
	if state.staleProject && !opts.Policy && !opts.Force {
		return fmt.Errorf("%s contains a stale project-policy hook; run zta init --policy", path)
	}
	if !opts.Policy && state.projectCommand != "" {
		desired = state.projectCommand
	}
	complete := claudeStyleComplete(cfg, matcher, desired)
	if state.has && complete && !opts.Force && (!opts.Policy || state.allDesired) {
		p.Changes = append(p.Changes, Change{path, "skip", "zta guard hook already present"})
		return nil
	}

	hooks, _ := cfg["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	pre, _ := hooks["PreToolUse"].([]any)
	pre = withoutZtaGuard(pre)
	pre = append(pre, map[string]any{
		"matcher": matcher,
		"hooks":   []any{map[string]any{"type": "command", "command": desired}},
	})
	hooks["PreToolUse"] = pre
	cfg["hooks"] = hooks

	return p.record(path, cfg, existed, "wire zta guard PreToolUse hook")
}

// wireEventHooks merges a `zta guard` command into per-event hook arrays for
// agents whose config shape is {version, hooks:{<event>:[{type,command}]}}
// (Cursor, Copilot).
func (p *Plan) wireEventHooks(path, agent string, events []string, projectPolicyToken string, opts Options) error {
	cfg, existed, err := loadJSONObject(path)
	if err != nil {
		return err
	}
	desired := guardCmd(agent, projectPolicyToken)
	if agent == "copilot" && hasMixedCopilotCommands(cfg, events) && !opts.Force {
		return fmt.Errorf("%s contains customized Copilot shell commands; use --force to replace them", path)
	}
	state := inspectGuardState(eventGuardCommands(cfg, events), agent, desired, p.root)
	if state.custom && !opts.Force {
		return fmt.Errorf("%s contains a customized zta guard; use --force to replace it", path)
	}
	if state.staleProject && !opts.Policy && !opts.Force {
		return fmt.Errorf("%s contains a stale project-policy hook; run zta init --policy", path)
	}
	if !opts.Policy && state.projectCommand != "" {
		desired = state.projectCommand
	}
	complete := eventHooksComplete(cfg, events, agent, desired)
	if state.has && complete && !opts.Force && (!opts.Policy || state.allDesired) {
		p.Changes = append(p.Changes, Change{path, "skip", "zta guard hook already present"})
		return nil
	}

	if _, ok := cfg["version"]; !ok {
		cfg["version"] = 1
	}
	hooks, _ := cfg["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}
	for _, ev := range events {
		arr, _ := hooks[ev].([]any)
		arr = withoutZtaEntries(arr)
		hooks[ev] = append(arr, guardHookEntry(agent, desired))
	}
	cfg["hooks"] = hooks

	return p.record(path, cfg, existed, "wire zta guard hook for "+strings.Join(events, ", "))
}

// record marshals cfg and queues the write as a create/update change.
func (p *Plan) record(path string, cfg map[string]any, existed bool, detail string) error {
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	action := "create"
	if existed {
		action = "update"
	}
	p.writes[path] = append(out, '\n')
	p.Changes = append(p.Changes, Change{path, action, detail})
	return nil
}

func guardCmd(agent, projectPolicyToken string) string {
	cmd := "zta guard --agent " + agent
	if projectPolicyToken != "" {
		cmd += " --project-policy-root " + projectPolicyToken
	}
	return cmd
}

// guardHookEntry builds the per-event hook entry that invokes `zta guard`.
// Copilot's documented hook format keys the command by shell (bash/powershell);
// the bare cross-platform "command" field is only confirmed in Copilot's Linux
// cloud sandbox, so for the local CLI we set bash and powershell explicitly and
// keep "command" as the documented fallback. The invocation is shell-agnostic
// (no pipes, quotes, or env expansion), so the same string serves all three.
// Keeping "command" also preserves idempotency: containsZtaGuard keys off it.
func guardHookEntry(agent, cmd string) map[string]any {
	if agent == "copilot" {
		return map[string]any{"type": "command", "bash": cmd, "powershell": cmd, "command": cmd}
	}
	return map[string]any{"type": "command", "command": cmd}
}

func verifyNote(label string) string {
	return fmt.Sprintf("%s hook wired. Verify it actually blocks: attempt a denied command (e.g. a force-push) and confirm zta denies it — hook schemas vary by version.", label)
}

// loadJSONObject reads a JSON object file into a map, returning whether it
// existed. A missing file yields an empty map.
func loadJSONObject(path string) (map[string]any, bool, error) {
	cfg := map[string]any{}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, true, fmt.Errorf("config must be a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return nil, false, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, false, nil
		}
		return nil, false, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, true, fmt.Errorf("parse %s: %w", path, err)
	}
	return cfg, true, nil
}

// scaffoldAgentPolicy writes a shared acceptable-use policy if none exists.
// A legacy CLAUDE.md remains authoritative to avoid duplicate policy files.
func (p *Plan) scaffoldAgentPolicy(opts Options) error {
	path := filepath.Join(opts.Dir, "AGENTS.md")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("AGENTS.md must be a regular file: %s", path)
		}
		p.Changes = append(p.Changes, Change{path, "skip", "AGENTS.md already exists"})
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	legacyPath := filepath.Join(opts.Dir, "CLAUDE.md")
	if info, err := os.Lstat(legacyPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("CLAUDE.md must be a regular file: %s", legacyPath)
		}
		p.Changes = append(p.Changes, Change{legacyPath, "skip", "legacy acceptable-use policy already exists"})
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	p.writes[path] = []byte(agentPolicyTemplate)
	p.Changes = append(p.Changes, Change{path, "create", "acceptable-use policy (GV-01)"})
	return nil
}

// scaffoldGitignore ensures the machine-local audit log is git-ignored.
func (p *Plan) scaffoldGitignore(opts Options) error {
	path := filepath.Join(opts.Dir, ".gitignore")
	const entry = ".zta/logs/"
	block := "# zta runtime audit log (machine-local)\n" + entry + "\n"

	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf(".gitignore must be a regular file: %s", path)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		p.writes[path] = []byte(block)
		p.Changes = append(p.Changes, Change{path, "create", "ignore zta audit log"})
		return nil
	}
	if strings.Contains(string(b), entry) {
		return nil // already ignored; leave the file untouched
	}
	content := string(b)
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	p.writes[path] = []byte(content + "\n" + block)
	p.Changes = append(p.Changes, Change{path, "update", "ignore zta audit log"})
	return nil
}

// scaffoldPolicy writes a zta.json mirroring the built-in defaults so users can
// see and edit exactly what is enforced.
func (p *Plan) scaffoldPolicy(opts Options) error {
	path := filepath.Join(opts.Dir, "zta.json")
	info, err := os.Lstat(path)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	if exists {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("policy must be a regular file, not a symlink or special file: %s", path)
		}
		multipleLinks, err := hasMultipleHardLinks(path, info)
		if err != nil {
			return fmt.Errorf("inspect policy link count: %w", err)
		}
		if multipleLinks {
			return fmt.Errorf("policy must not have hard-link aliases: %s", path)
		}
		if !opts.Force {
			if _, err := policy.Load(path, false); err != nil {
				return fmt.Errorf("validate existing policy: %w", err)
			}
			p.Changes = append(p.Changes, Change{path, "skip", "validated existing active policy"})
			return nil
		}
	}
	b, err := json.MarshalIndent(policy.Default(), "", "  ")
	if err != nil {
		return err
	}
	p.writes[path] = append(b, '\n')
	action := "create"
	if exists {
		action = "update"
	}
	p.Changes = append(p.Changes, Change{path, action, "starter policy mirroring built-in defaults"})
	return nil
}

type guardState struct {
	has            bool
	custom         bool
	allDesired     bool
	projectCommand string
	staleProject   bool
}

func claudeStyleGuardCommands(cfg map[string]any) []string {
	var commands []string
	hooks, _ := cfg["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)
	for _, value := range pre {
		group, _ := value.(map[string]any)
		entries, _ := group["hooks"].([]any)
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			if entry["type"] == "command" {
				if command, _ := entry["command"].(string); command != "" {
					commands = append(commands, command)
				}
			}
		}
	}
	return commands
}

func eventGuardCommands(cfg map[string]any, events []string) []string {
	var commands []string
	hooks, _ := cfg["hooks"].(map[string]any)
	for _, event := range events {
		entries, _ := hooks[event].([]any)
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			if entry["type"] != "command" {
				continue
			}
			for _, key := range []string{"command", "bash", "powershell"} {
				if command, _ := entry[key].(string); command != "" {
					commands = append(commands, command)
				}
			}
		}
	}
	return commands
}

func hasMixedCopilotCommands(cfg map[string]any, events []string) bool {
	hooks, _ := cfg["hooks"].(map[string]any)
	for _, event := range events {
		entries, _ := hooks[event].([]any)
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			if entry["type"] != "command" {
				continue
			}
			var first string
			hasZta := false
			mixed := false
			for _, key := range []string{"command", "bash", "powershell"} {
				command, _ := entry[key].(string)
				if command == "" {
					continue
				}
				if first == "" {
					first = command
				} else if command != first {
					mixed = true
				}
				hasZta = hasZta || strings.Contains(command, "zta guard")
			}
			if hasZta && mixed {
				return true
			}
		}
	}
	return false
}

func claudeStyleComplete(cfg map[string]any, matcher, desired string) bool {
	hooks, _ := cfg["hooks"].(map[string]any)
	pre, _ := hooks["PreToolUse"].([]any)
	for _, value := range pre {
		group, _ := value.(map[string]any)
		if group == nil || group["matcher"] != matcher {
			continue
		}
		entries, _ := group["hooks"].([]any)
		for _, entry := range entries {
			m, _ := entry.(map[string]any)
			if command, _ := m["command"].(string); m["type"] == "command" && command == desired {
				return true
			}
		}
	}
	return false
}

func eventHooksComplete(cfg map[string]any, events []string, agent, desired string) bool {
	hooks, _ := cfg["hooks"].(map[string]any)
	for _, event := range events {
		entries, _ := hooks[event].([]any)
		complete := false
		for _, value := range entries {
			entry, _ := value.(map[string]any)
			if entry == nil {
				continue
			}
			if agent == "copilot" {
				complete = entry["type"] == "command" && entry["command"] == desired && entry["bash"] == desired && entry["powershell"] == desired
			} else {
				complete = entry["type"] == "command" && entry["command"] == desired
			}
			if complete {
				break
			}
		}
		if !complete {
			return false
		}
	}
	return true
}

func inspectGuardState(commands []string, agent, desired, root string) guardState {
	state := guardState{allDesired: true}
	for _, cmd := range commands {
		if !strings.Contains(cmd, "zta guard") {
			continue
		}
		state.has = true
		if cmd != desired {
			state.allDesired = false
		}
		kind, token := generatedGuardKind(cmd, agent)
		switch kind {
		case "project":
			decoded, _ := base64.RawURLEncoding.DecodeString(token)
			if filepath.Clean(string(decoded)) != root {
				state.staleProject = true
			} else if state.projectCommand == "" {
				state.projectCommand = cmd
			}
		case "legacy":
		default:
			state.custom = true
		}
	}
	return state
}

func collectGuardCommands(v any, commands *[]string) {
	switch value := v.(type) {
	case map[string]any:
		for key, child := range value {
			if key == "command" || key == "bash" || key == "powershell" {
				if command, ok := child.(string); ok {
					*commands = append(*commands, command)
				}
			}
			collectGuardCommands(child, commands)
		}
	case []any:
		for _, child := range value {
			collectGuardCommands(child, commands)
		}
	}
}

func generatedGuardKind(command, agent string) (string, string) {
	if command == guardCmd(agent, "") {
		return "legacy", ""
	}
	fields := strings.Fields(command)
	if len(fields) != 6 || fields[0] != "zta" || fields[1] != "guard" || fields[2] != "--agent" ||
		fields[3] != agent || fields[4] != "--project-policy-root" {
		return "", ""
	}
	root, err := base64.RawURLEncoding.DecodeString(fields[5])
	if err != nil || !filepath.IsAbs(string(root)) || filepath.Clean(string(root)) != string(root) {
		return "", ""
	}
	return "project", fields[5]
}

// containsZtaGuard reports whether any "command" value anywhere in the config
// already invokes `zta guard`, making init idempotent across config shapes.
func containsZtaGuard(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for _, key := range []string{"command", "bash", "powershell"} {
			if cmd, _ := t[key].(string); strings.Contains(cmd, "zta guard") {
				return true
			}
		}
		for _, x := range t {
			if containsZtaGuard(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if containsZtaGuard(x) {
				return true
			}
		}
	}
	return false
}

// withoutZtaGuard drops Claude-style PreToolUse groups that contain a zta guard.
func withoutZtaGuard(pre []any) []any {
	out := pre[:0:0]
	for _, value := range pre {
		group, ok := value.(map[string]any)
		if !ok {
			if !containsZtaGuard(value) {
				out = append(out, value)
			}
			continue
		}
		hooks, ok := group["hooks"].([]any)
		if !ok {
			if !containsZtaGuard(group) {
				out = append(out, group)
			}
			continue
		}
		filtered := withoutZtaEntries(hooks)
		if len(filtered) == 0 {
			continue
		}
		copyGroup := make(map[string]any, len(group))
		for key, child := range group {
			copyGroup[key] = child
		}
		copyGroup["hooks"] = filtered
		out = append(out, copyGroup)
	}
	return out
}

// withoutZtaEntries drops flat per-event hook entries that invoke zta guard.
func withoutZtaEntries(arr []any) []any {
	out := arr[:0:0]
	for _, e := range arr {
		if !containsZtaGuard(e) {
			out = append(out, e)
		}
	}
	return out
}
