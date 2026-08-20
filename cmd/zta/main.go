// Command zta is an agent-agnostic zero-trust enforcement tool for AI coding
// agents. It evaluates each agent operation against a security policy and blocks
// dangerous ones, using each agent's native interception where available and an
// OS-level sandbox where it is not.
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/networkdefendersecurity/zta/internal/adapter"
	_ "github.com/networkdefendersecurity/zta/internal/adapter/claudecode"
	_ "github.com/networkdefendersecurity/zta/internal/adapter/codex"
	_ "github.com/networkdefendersecurity/zta/internal/adapter/copilot"
	_ "github.com/networkdefendersecurity/zta/internal/adapter/cursor"
	"github.com/networkdefendersecurity/zta/internal/audit"
	"github.com/networkdefendersecurity/zta/internal/auditlog"
	"github.com/networkdefendersecurity/zta/internal/engine"
	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/sandbox"
	"github.com/networkdefendersecurity/zta/internal/setup"
)

// version is set at release build time via -ldflags "-X main.version=...".
// A plain "go build" leaves this at its default; versionString falls back
// to the Go toolchain's automatic VCS stamp in that case.
var version = "0.1.0-dev"

// versionString returns the release version if the binary was built with
// -ldflags "-X main.version=...", or a commit-based fallback derived from
// the VCS info the Go toolchain embeds automatically in module builds.
func versionString() string {
	if version != "0.1.0-dev" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return version
	}
	var revision string
	var modified bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return version
	}
	if len(revision) > 12 {
		revision = revision[:12]
	}
	suffix := ""
	if modified {
		suffix = "-dirty"
	}
	return fmt.Sprintf("%s+%s%s", version, revision, suffix)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		cmdInit(os.Args[2:])
	case "guard":
		cmdGuard(os.Args[2:])
	case "run":
		cmdRun(os.Args[2:])
	case "audit":
		cmdAudit(os.Args[2:])
	case "log":
		cmdLog(os.Args[2:])
	case "__shim": // internal: invoked by sandbox shim wrappers, not by users
		cmdShim(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Printf("zta %s\n", versionString())
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "zta: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `zta %s — zero-trust enforcement for AI coding agents

Usage:
  zta init [--agent NAME] [--dir DIR] [--policy] [--dry-run]   wire enforcement into a repo
  zta guard --agent <name> [--root DIR] [--policy FILE]   evaluate one operation from stdin (hook tier)
  zta run [--backend shim|docker] [--image IMG] [--policy FILE] -- <cmd...>  launch a command in the sandbox tier
  zta audit [DIR] [--strict]                              score agent config against the control catalog
  zta log [--no-follow] [--blocked|--allowed] [-n N]      tail the decision audit log (live by default)
  zta version                                             print version
  zta help                                                show this help

Adapters: %s
`, versionString(), strings.Join(adapter.Names(), ", "))
}

// cmdInit wires zta enforcement into a repo for a coding agent and scaffolds the
// supporting policy docs. It is idempotent; --dry-run previews changes.
func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	agent := fs.String("agent", "claude-code", "coding agent to wire")
	dir := fs.String("dir", ".", "target repository directory")
	pol := fs.Bool("policy", false, "also scaffold a zta.json starter policy")
	dry := fs.Bool("dry-run", false, "show planned changes without writing")
	force := fs.Bool("force", false, "overwrite existing zta wiring / scaffolds")
	fs.Parse(args)

	plan, err := setup.BuildPlan(setup.Options{Dir: *dir, Agent: *agent, Policy: *pol, Force: *force})
	if err != nil {
		fmt.Fprintf(os.Stderr, "zta init: %v\n", err)
		os.Exit(1)
	}

	if len(plan.Changes) == 0 && len(plan.Notes) == 0 {
		fmt.Println("zta init: nothing to do")
		return
	}
	for _, c := range plan.Changes {
		fmt.Printf("  %-7s %s  (%s)\n", c.Action, c.Path, c.Detail)
	}
	for _, n := range plan.Notes {
		fmt.Printf("\n  note: %s\n", n)
	}

	if *dry {
		fmt.Println("\n(dry run — nothing written)")
		return
	}
	if err := plan.Apply(); err != nil {
		fmt.Fprintf(os.Stderr, "zta init: write failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\nDone. Ensure the `zta` binary is on PATH, then run `zta audit %s` to see remaining gaps.\n", *dir)
}

// cmdGuard is the enforcement entrypoint invoked by an agent's native hook. It
// reads one interception payload on stdin, evaluates it, and exits with the
// code the agent expects (0 allow, non-zero block). It is fail-closed: payloads
// it cannot parse are blocked.
func cmdGuard(args []string) {
	fs := flag.NewFlagSet("guard", flag.ExitOnError)
	agentName := fs.String("agent", "claude-code", "coding agent whose protocol to speak")
	root := fs.String("root", defaultRoot(), "project root used to scope policy-integrity protection")
	policyFile := fs.String("policy", "", "optional JSON policy file overriding defaults")
	projectPolicyRoot := fs.String("project-policy-root", "", "base64url project root whose zta.json policy is required")
	askMode := fs.String("ask", askModeDefault(), "how to handle an ask verdict: native | deny")
	fs.Parse(args)

	// Any unexpected failure must exit 2. Claude Code reads 2 as a block and
	// treats every other non-zero exit as if it were 0, so a panic that exited
	// 1 or 3 would let the tool call proceed.
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "zta: internal error, blocking: %v\n", r)
			os.Exit(2)
		}
	}()

	a, ok := adapter.Get(*agentName)
	if !ok {
		fmt.Fprintf(os.Stderr, "zta: no adapter for agent %q (have: %s)\n", *agentName, strings.Join(adapter.Names(), ", "))
		os.Exit(2)
	}

	effectivePolicy := effectivePolicyFile(*policyFile, *projectPolicyRoot)
	selectedPolicy, selectedRoot, err := resolvePolicySelection(effectivePolicy, *projectPolicyRoot, *root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zta: policy selection failed, blocking: %v\n", err)
		os.Exit(2)
	}
	pol, err := policy.Load(selectedPolicy, selectedPolicy == "")
	if err != nil {
		// Cannot load policy → fail closed.
		fmt.Fprintf(os.Stderr, "zta: policy load failed, blocking: %v\n", err)
		os.Exit(2)
	}
	pol.ProjectRoot = selectedRoot
	pol.PolicyPath = selectedPolicy

	ev, err := a.Parse(os.Stdin)
	if err == adapter.ErrPassthrough {
		os.Exit(0) // not a gated operation
	}
	if err != nil {
		// Unparseable gated payload → fail closed.
		fmt.Fprintf(os.Stderr, "zta: could not parse operation, blocking: %v\n", err)
		os.Exit(2)
	}

	d := engine.Evaluate(pol, ev).Resolve(ev, *askMode)
	auditlog.Log(pol.ProjectRoot, ev, d)
	os.Exit(a.Respond(os.Stdout, os.Stderr, d))
}

// askModeDefault reads ZTA_ASK_MODE so an operator can force denials without
// editing an integrity-protected policy file.
func askModeDefault() string {
	if m := os.Getenv("ZTA_ASK_MODE"); m != "" {
		return m
	}
	return policy.AskNative
}

// cmdRun launches a command in the sandbox tier. The default `shim` backend puts
// a shim PATH in front of the command so execution routes through the engine;
// the `docker` backend additionally isolates the agent in a hardened container.
// Everything after `--` is the command to run.
func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "project root used to scope policy-integrity protection")
	policyFile := fs.String("policy", "", "optional JSON policy file overriding defaults")
	projectPolicyRoot := fs.String("project-policy-root", "", "base64url project root whose zta.json policy is required")
	backend := fs.String("backend", "shim", "enforcement backend: shim | docker")
	image := fs.String("image", "", "container image (docker backend)")
	network := fs.String("network", "none", "container network mode (docker backend); use bridge if the agent CLI runs in the container and must reach its model backend")
	maskSecrets := fs.Bool("mask-secrets", true, "mask repo secret files inside the container (docker backend)")
	tty := fs.Bool("tty", false, "allocate a pseudo-TTY in the container (docker backend; for interactive agents)")
	var mounts stringSlice
	fs.Var(&mounts, "mount", "extra `-v` mount spec for the container; repeatable (docker backend)")
	fs.Parse(args)

	cmd := fs.Args()
	if len(cmd) == 0 {
		fmt.Fprintln(os.Stderr, "zta run: nothing to run\nusage: zta run [--backend shim|docker] [flags] -- <command...>")
		os.Exit(2)
	}
	effectivePolicy := effectivePolicyFile(*policyFile, *projectPolicyRoot)
	selectedPolicy, selectedRoot, err := resolvePolicySelection(effectivePolicy, *projectPolicyRoot, *root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "zta run: policy selection failed: %v\n", err)
		os.Exit(2)
	}
	if selectedPolicy != "" {
		if _, err := policy.Load(selectedPolicy, false); err != nil {
			fmt.Fprintf(os.Stderr, "zta run: policy load failed: %v\n", err)
			os.Exit(2)
		}
	}

	var code int
	err = nil
	switch *backend {
	case "shim", "":
		code, err = sandbox.Run(cmd, sandbox.Options{PolicyFile: selectedPolicy, Root: selectedRoot})
	case "docker":
		code, err = sandbox.RunDocker(cmd, sandbox.DockerOptions{
			Image:       *image,
			Root:        absPath(selectedRoot),
			Network:     *network,
			PolicyFile:  selectedPolicy,
			ExtraMounts: mounts,
			MaskSecrets: *maskSecrets,
			TTY:         *tty,
		})
	default:
		fmt.Fprintf(os.Stderr, "zta run: unknown backend %q (use shim or docker)\n", *backend)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "zta run: %v\n", err)
		os.Exit(2)
	}
	os.Exit(code)
}

// stringSlice collects a repeatable string flag.
type stringSlice []string

func (s *stringSlice) String() string { return strings.Join(*s, ", ") }
func (s *stringSlice) Set(v string) error {
	*s = append(*s, v)
	return nil
}

// absPath resolves p to an absolute path, leaving "" untouched.
func absPath(p string) string {
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func effectivePolicyFile(flagValue, projectPolicyRoot string) string {
	if flagValue != "" || projectPolicyRoot != "" {
		return flagValue
	}
	return os.Getenv("ZTA_POLICY")
}

// resolvePolicySelection resolves an explicit policy or a generated project
// trust anchor. Only no selection permits compiled defaults.
func resolvePolicySelection(policyFile, encodedRoot, root string) (string, string, error) {
	if policyFile != "" && encodedRoot != "" {
		return "", "", fmt.Errorf("--policy/ZTA_POLICY conflicts with --project-policy-root")
	}
	if encodedRoot != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(encodedRoot)
		if err != nil {
			return "", "", fmt.Errorf("decode project policy root: %w", err)
		}
		projectRoot := string(decoded)
		if projectRoot == "" || strings.ContainsRune(projectRoot, 0) || !filepath.IsAbs(projectRoot) || filepath.Clean(projectRoot) != projectRoot {
			return "", "", fmt.Errorf("project policy root must be a clean absolute path")
		}
		currentRoot, err := filepath.Abs(root)
		if err != nil {
			return "", "", fmt.Errorf("resolve current project root: %w", err)
		}
		currentRoot, err = filepath.EvalSymlinks(currentRoot)
		if err != nil {
			return "", "", fmt.Errorf("resolve current project root symlinks: %w", err)
		}
		rel, err := filepath.Rel(projectRoot, filepath.Clean(currentRoot))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", "", fmt.Errorf("project policy root is stale; run zta init --policy again")
		}
		return filepath.Join(projectRoot, "zta.json"), projectRoot, nil
	}
	if policyFile == "" {
		return "", root, nil
	}
	abs, err := filepath.Abs(policyFile)
	if err != nil {
		return "", "", fmt.Errorf("resolve policy path: %w", err)
	}
	return filepath.Clean(abs), root, nil
}

// cmdAudit scores a repository's agent configuration against the Foundation
// control catalog and exits non-zero if a repo-scope control fails, so CI can
// gate AI-generated changes.
func cmdAudit(args []string) {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	strict := fs.Bool("strict", false, "also fail the build on PARTIAL results")
	fs.Parse(args)

	root := "."
	if rest := fs.Args(); len(rest) > 0 {
		root = rest[0]
	}
	os.Exit(audit.Run(os.Stdout, root, *strict, isTTY(os.Stdout)))
}

// cmdLog tails the decision audit log, allowing or block-only filtering. It
// follows live by default (like `tail -f`); --no-follow prints and exits.
func cmdLog(args []string) {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	root := fs.String("root", defaultRoot(), "project root used to locate the audit log")
	noFollow := fs.Bool("no-follow", false, "print recent decisions and exit instead of tailing live")
	blocked := fs.Bool("blocked", false, "show only blocked decisions")
	allowed := fs.Bool("allowed", false, "show only allowed decisions")
	asked := fs.Bool("ask", false, "show only decisions put to a human")
	n := fs.Int("n", 10, "show the last N matching decisions before following (0 = all)")
	asJSON := fs.Bool("json", false, "emit raw JSONL instead of the human-readable form")
	fs.Parse(args)

	err := auditlog.View(os.Stdout, auditlog.ViewOptions{
		Root:        *root,
		Follow:      !*noFollow,
		Lines:       *n,
		OnlyBlocked: *blocked,
		OnlyAllowed: *allowed,
		OnlyAsk:     *asked,
		JSON:        *asJSON,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "zta log: %v\n", err)
		os.Exit(1)
	}
}

// cmdShim is the internal entrypoint each sandbox shim wrapper invokes. It
// evaluates the intercepted command and, if allowed, execs the real binary.
func cmdShim(args []string) {
	fs := flag.NewFlagSet("__shim", flag.ExitOnError)
	name := fs.String("name", "", "intercepted tool name")
	fs.Parse(args)
	os.Exit(sandbox.Shim(*name, fs.Args()))
}

// isTTY reports whether f is a terminal, used to decide on ANSI color.
func isTTY(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// defaultRoot prefers an agent-provided project dir, falling back to cwd.
func defaultRoot() string {
	for _, k := range []string{"ZTA_PROJECT_DIR", "CLAUDE_PROJECT_DIR"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return ""
}
