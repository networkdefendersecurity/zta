# Architecture

`zta` separates *what is dangerous* (the policy and engine — written once, shared
by every agent) from *how an agent expresses an operation* (the adapters — small,
per-agent). This document explains the pieces and how to extend them.

## Design principles

1. **Agent-agnostic core.** All policy logic operates on a normalized event. No
   agent-specific knowledge leaks into the engine.
2. **Minimal dependencies.** The binary links one third-party module,
   `mvdan.cc/sh/v3` (three packages: `syntax`, `expand`, `internal`). Nothing
   else. Secure defaults are compiled in, so the tool is correct with no config
   file, and the build stays a single static binary with no cgo.

   This principle read "zero dependencies" until the shell parser landed. The
   trade was deliberate. A regex cannot tell a command from a quoted string, so
   the guard both missed real attacks and blocked ordinary work. See
   [Structural command analysis](#structural-command-analysis). The parser is
   pinned by version and hash in `go.mod` and `go.sum`. Its transitive
   requirements are test-only and never link into the binary. Verify with
   `go list -deps ./cmd/zta`.
3. **Fail closed.** Anything the guard cannot parse or evaluate is *blocked*, not
   allowed.
4. **Honest assurance tiers.** Where an agent has no enforceable hook, that is
   stated, not papered over. See [Enforcement tiers](#enforcement-tiers).

## Package layout

```
cmd/zta                 CLI entrypoint and command dispatch
internal/policy         Event/Decision model, Rule, Policy, embedded defaults, loader
internal/engine         Evaluate(policy, event) -> decision  (the heart)
internal/shellast       shell command -> []Invocation  (structural normalizer)
internal/adapter        Adapter interface + registry
internal/adapter/...    one package per supported agent (e.g. claudecode)
```

## The normalized event

Every agent operation an adapter cares about collapses into one shape
(`policy.Event`):

| Field | Meaning |
|-------|---------|
| `Action` | `exec`, `file_read`, `file_write`, `network`, or `mcp` |
| `Command` | shell command, for `exec` |
| `Path` | target file, for file actions |
| `Content` | content being written, for `file_write` (used by secret scanning) |
| `URL` | target URL, for `network` (e.g. `WebFetch`) |
| `Tool` | tool name, for `mcp` (e.g. `mcp__github__create_issue`) |
| `Agent` | originating agent id |
| `Session` | agent session id, for audit attribution |
| `Cwd` | agent working directory, for relative path resolution |
| `Shell` | command language, when the adapter can identify it |
| `PermissionMode` | agent permission mode, used to decide if a human can answer an `Ask` |

A new operation class (the `network` and `mcp` actions were added this way)
becomes a new `Action` plus the rules that evaluate it — added in one place,
inherited by all adapters.

## The engine

`engine.Evaluate(p *policy.Policy, e *policy.Event) policy.Decision` is pure and
side-effect-free. Decision order:

1. **`exec`** → match `Command` against `DenyExec`.
2. **`file_read` / `file_write`** → canonicalize the path, then the dotenv
   basename check, then `DenyPath`.
3. **`file_write`** also → `ProtectWrite` (scoped to the project root), then
   `RestrictWritesToRoot` (opt-in; off by default), then `SecretContent`
   against `Content`.
4. **`network`** → match `URL` against `DenyNetwork` (SSRF/scheme shapes).
5. **`mcp`** → match `Tool` against `DenyMCP`, then require a match against
   `AllowMCP` (empty by default, which blocks every call).

Default verdict is **allow** for every action except `mcp`, which is
default-**closed** — see [MCP: the one default-closed
action](#mcp-the-one-default-closed-action). Otherwise the first matching rule
blocks and names the control and rule that fired.

### Path canonicalization

Every path rule matches the *resolved* destination, not the string the agent
supplied: relative paths are joined to the project root, `../` is collapsed, and
symlinks are resolved (`resolvePath`/`resolveRoot` in `engine.go`). The write
target usually doesn't exist yet, so `filepath.EvalSymlinks` is applied to the
deepest existing ancestor and the remaining components re-joined. The project
root is canonicalized the same way, so containment is compared between two paths
in one namespace — otherwise a root under a symlinked parent would contain
nothing.

This closes audit finding **F9**: a `Read` of `notes.txt` that is a symlink to
`.env`, and a `Write` through a link whose name never mentions `.git/`, are both
caught now. It is best-effort by construction — if nothing resolves, the cleaned
path is used, which is never weaker than the raw one. Interpreter-driven I/O
(`python -c "open('.env')"`) remains an OS-tier concern.

### Project-root scoping

`ProtectWrite` rules (the policy directory and `.git/`) only fire when the target
path resolves *inside* the project root (`Policy.ProjectRoot`). This prevents the
guard from protecting unrelated `.claude/` or `.git/` directories elsewhere on
disk — e.g. an agent legitimately editing `~/.claude/` for a *different* project.
Relative paths are treated as in-tree; an empty root disables scoping.

Note the polarity trap in `withinProject`. "Relative paths are in-tree" is
fail-**closed** for a deny-list caller like `ProtectWrite` (unknown → block) and
would be fail-**open** for an allow-list caller (unknown → permit). Inverting the
question inverts the safety of the default, which is why `RestrictWritesToRoot`
resolves the path before asking and never lets a relative path reach it.

### Protecting the active policy file

`ProtectWrite` covers `.claude/`, `.codex/`, `.cursor/`, `.github/hooks/`, and
`.zta/`. These patterns stop an agent from editing its own guardrails. A repo
running on a custom `--policy`/`ZTA_POLICY` file — the common case, since `zta init
--policy` scaffolds a bare `zta.json` at the project root — has a policy file
that matches none of these patterns, so `ProtectWrite` never sees it. Nothing else
stopped a `Write` tool call from rewriting that file (e.g. appending itself to
`AllowMCP`) and having the change take effect on the agent's very next tool
call, since `zta guard` reloads the policy fresh on every invocation — nothing
caches the file it was launched with.

`Policy.PolicyPath` closes this: `cmd/zta` and the sandbox shim set it to the
resolved absolute path of whatever `--policy`/`ZTA_POLICY` pointed at, and
`engine.policyFileTamper` blocks any `file_write` whose canonicalized
destination equals it — control `IR-01`, same as `ProtectWrite`. Unlike
`ProtectWrite`, it is not scoped to the project root: the active policy file is
the trust anchor regardless of where it lives, and it is a no-op when
`PolicyPath` is unset (running on compiled-in defaults, no `--policy` file
exists to tamper with). `redteam/cases.json`'s `piw-04`/`piw-05` are the
regression guards.

### Restricting writes to the project root (opt-in)

`RestrictWritesToRoot` (`"restrict_writes_to_root": true`) denies any write whose
canonicalized destination falls outside the project root, with `AllowWriteOutside`
as the exception list. It is the engine's one allow-list check — the project tree
is permitted, everything else is denied by name.

Off by default: turning it on is a repo's call, and defaulting it on would break
existing installs that write outside the tree on purpose. (Contrast `AllowMCP`,
below — same allow-list shape, opposite default, because an unnamed MCP server
is a much easier thing to live without than an unnamed write path.) Two design
notes:

- **`AllowWriteOutside` is the only rule set that weakens policy.** Every other
  set adds a block; this one removes one, so a broad pattern disables the control
  silently. The defaults are deliberately minimal (`/tmp`, `/var/tmp`,
  `~/.claude/plans/`) because the surface is small — build and cache traffic goes
  through the shell, which never produces a `file_write` event.
- **Enabled with no usable root, it blocks and says so.** Failing open would
  leave a repo believing it has a restriction it doesn't have.

Coverage is bounded by what becomes a `file_write` event at all: a declared write
tool call carrying a path. Shell redirects are exec text, and Codex's
`apply_patch` carries no path. `redteam/cases.json` records both as `GAP` cases
rather than leaving the matrix implying coverage.

### Why some checks are code, not regex

Go's regexp engine is RE2, which has no lookahead. The dotenv rule ("block
`.env*` except `.env.example|.sample|.template`") is therefore a basename check
in code rather than a negative-lookahead pattern. Everything else is RE2.

RE2 also has no look**behind**. This changes how a command rule must anchor. An
anchor must *consume* a character. A consuming anchor is only as good as its
character set. `destructive-delete` first anchored on a separator class:
`(^|[;&|[:space:]])` at the front and `([[:space:]]|/|$)` at the back. Neither
end included the quote or paren characters. As a result, `sh -c 'rm -rf /'` and
`$(rm -rf /)` matched at neither end. A fix to one end alone changed nothing.
Use `\b` instead. RE2 supports it. It accepts every character that a separator
class accepts, because start, `;&|`, whitespace, `\` and `/` are all non-word
characters. It also accepts the characters that such a class usually omits.

Two related traps caused real defects in this repo:

- **A negated character class matches `\n`.** `[^|;&]*` must stay inside one
  command. But a newline is also a command separator, so the class must exclude
  it. If it does not, one match can cross unrelated lines of a multi-line
  command.
- **Match the token, not the substring.** A bare list of command names matches
  inside longer words. `dd` matches inside `add`. A bare `\.\.` matches inside
  ordinary filenames such as `file..txt`. Bind these patterns to word edges or
  to path-component edges.

## Structural command analysis

`internal/shellast` parses a shell command and returns the list of commands the
shell will actually run. It exists because the two defect classes above are not
independent bugs. Both come from matching text instead of structure.

A regex has no concept of a command name, a flag, or an operand. It cannot tell
code from data, so it matches inside a quoted commit message. It cannot see into
`sh -c` or `$( )`, so it misses wrapped commands. Each new pattern trades a
bypass for a false positive, or the reverse. `Parse` answers a different
question: what argv does this text produce?

```
"sudo sh -c 'rm -rf /'"  ->  [top]           sudo sh -c rm -rf /
                             [sudo-wrapped]  sh -c rm -rf /
                             [interpreter-c] rm -rf /
```

Three properties carry the safety of the package:

**Unresolved is the zero value.** A word that depends on a variable, a command
substitution, or a glob cannot be proven, and `Resolution` says so. Making
`Unresolved` zero means a field nobody set stays unsafe. If `Resolved` were
zero, every forgotten field would claim to be a proven empty string.

**Poison, never drop.** Word rendering runs two passes. The first pass scans the
parse tree and poisons on any expansion. The second pass calls
`expand.Fields` only on what survived, purely to unescape and to decode `$'...'`
quoting. The order matters. Calling the expander first fails open, because it
renders `"$HOME"` against an empty environment as the empty string and reports
no error. That turns "cannot prove this path" into "this path is harmless".
`sentinelEnv` backs the structural pass at run time: any variable lookup other
than `IFS` or `PWD` means an expansion escaped pass 1, and the word is
discarded.

The same rule applies to statements. `command()` is a closed type switch over a
third-party AST, and a node kind it does not name would contribute nothing.
"No invocation" reads downstream as "nothing to check", which is a silent allow.
So `sweep()` walks the tree a second time and emits a poisoned entry for every
`CallExpr` the structured pass never visited. A gap in the switch degrades to
"cannot prove" instead of vanishing.

**Some commands are not wrappers.** `sudo`, `env`, and `timeout` run the command
in their trailing arguments, so that command is analyzed in their place.
`xargs`, `script`, and `parallel` look similar and are not: they build argv from
stdin, so the dangerous operand is absent from the command text. Unwrapping
`echo / | xargs rm -rf` would produce a tidy `rm -rf` with no operand, which
reads as harmless. These are poisoned instead.

Wrapper option grammar is explicit. A known flag can consume zero or one
arguments. `--` ends option parsing. An unknown option, missing value, or
unsupported execution mode poisons the wrapper boundary. The engine returns
`Ask` instead of guessing. This also prevents poisoned analysis from vetoing a
text denial.

Resource caps bound the work. Input size, recursion depth, and invocation count
each fail closed by setting `Truncated`, which callers must read as "unknown".
A parse error is returned as an error, never as an empty result: an attacker can
append text that the real shell tolerates and the parser rejects.

### How the two engines combine

Both the text rules and the structural rules run, and the structural ones can
move the verdict in either direction.

A structural rule reaches one of three findings. It **found** its condition, and
that unions with the text verdict to deny. It **proved the condition absent**,
which may overturn a text deny, but only for a rule it names in `vetoes` and
only when every rule naming that text rule agrees. Or it **could not tell**, and
the text verdict stands untouched.

Proving absence is an affirmative claim, never a shrug. The analysis must be
complete, no invocation may be an opaque executor such as `ssh`, `awk`, or
`npm run`, and every word in a position the rule guards must have resolved. A
commit message that merely mentions a delete clears all three, so the text rule
that matched its prose is overturned. An `awk` program clears none of them, so
it stays blocked: its payload runs code the parser never saw.

When the guarded position itself is unreadable, neither engine can answer and
the decision goes to a human as `Ask`.

`auditlog` records both opinions in the `shell` field, so the two can be
compared on real traffic. Run with `structural: "shadow"` to collect that
comparison without moving any verdict.

**Before you extend this package, read
[`STRUCTURAL-ENGINE.md`](STRUCTURAL-ENGINE.md).** It records the remaining work
and the findings that shaped the current design. Several of those findings
contradict the obvious approach. `expand.Literal` renders `"$HOME"` as the empty
string and reports no error, so expanding before poisoning fails open.

## Policy

`policy.Policy` holds eight rule sets — `DenyExec`, `DenyPath`, `ProtectWrite`,
`SecretContent`, `DenyNetwork`, `DenyMCP`, `AllowMCP`, and `AllowWriteOutside` —
each a list of `Rule{Name, Pattern, Control, Reason}`, plus the boolean
`RestrictWritesToRoot`. Any new set must be added to the slice `Compile` walks;
`Rule.Match` is nil-safe, so an uncompiled set silently never matches.

- `policy.Default()` returns the compiled-in secure baseline.
- `policy.Load(path, optional)` starts from the defaults and overlays a JSON
  file: any rule set present in the file *replaces* that default set; omitted
  sets are kept. The result is compiled (regexes validated) before use.

This "override by set" model keeps the common case (extend one category)
ergonomic while letting power users replace a category wholesale.

## Adapters

```go
type Adapter interface {
    Name() string
    Parse(r io.Reader) (*policy.Event, error)            // normalize one payload
    Respond(stdout, stderr io.Writer, d policy.Decision) int // emit verdict, return exit code
}
```

Adapters self-register in `init()`. `Parse` returns `adapter.ErrPassthrough` for
operations the guard does not gate (e.g. a tool type with no policy implications),
which the CLI treats as allow. `Respond` receives both streams because agents
disagree on where the verdict goes — some read a message from stderr plus the
exit code, others read a JSON object from stdout.

Each adapter accepts exactly one non-null JSON value. Unknown fields remain
valid for schema compatibility. A recognized operation must provide its
required typed fields. A parse error exits 2. Empty write content remains valid
when the content field exists. Copilot checks the MCP prefix before its generic
tool-name heuristics, so an MCP tool cannot become a write or exec event.

Four hook adapters ship, each speaking its agent's exact protocol (verified
against 2026 docs):

| Adapter | Input schema | Deny signal | Ask signal |
|---------|--------------|-------------|------------|
| `claude-code` | `tool_name` + `tool_input` | `hookSpecificOutput.permissionDecision: "deny"` + exit 2 + reason on stderr | `permissionDecision: "ask"` on exit 0 |
| `codex` | same as Claude (plus `apply_patch`) | exit 2 + reason on stderr | none; denies instead |
| `cursor` | `command` / `tool_name` / `file_path` per event | `{"permission":"deny"}` on stdout (+ exit 2) | `{"permission":"ask"}` on exit 0 |
| `copilot` | camelCase `toolName` + `toolArgs` | `{"permissionDecision":"deny"}` on stdout (+ exit 2) | `{"permissionDecision":"ask"}` on exit 0 |

An ask exits 0, because a prompt cannot also be a block, which gives up the
exit-code backstop the deny path keeps. Exit 2 is the only code Claude Code
reads as a block: every other non-zero exit is treated as 0 and the tool
proceeds, so `zta guard` exits 2 on any internal error and never 1.

Where the agent cannot prompt, an ask becomes a deny and never an allow. Codex
has no third state at all. Beyond that, `bypassPermissions`, a CI environment,
or `--ask deny` each force the same downgrade, recorded in the log as
`degraded: "ask->deny"`. The reverse would let an agent get a denied command run
by making its target unreadable.

Claude Code and Codex share `adapter.ClaudeStyleEvent`. Copilot's `toolArgs` key
names vary by version, so it tries common keys and falls back to scanning all
string values — a mis-guessed key must never let a dangerous command through.

### Adding an agent

1. Create `internal/adapter/<agent>/<agent>.go`.
2. Implement `Parse` (map the agent's interception JSON/format to an `Event`) and
   `Respond` (write the verdict in the agent's expected form, return its block
   exit code).
3. `adapter.Register(Adapter{})` in `init()`.
4. Blank-import the package in `cmd/zta/main.go` so it registers.

No engine or policy changes are required.

## Enforcement tiers

| Tier | How it intercepts | Assurance |
|------|-------------------|-----------|
| **Hook** | the agent invokes `zta guard` before each tool call | High where the agent has real, blocking hooks (Claude Code) |
| **Sandbox / shim** | `zta run` launches the agent with a shim `PATH` that routes command execution through the engine | Catches commands the agent runs, regardless of cooperation |
| **Sandbox / container** | `zta run --backend=docker` isolates the agent in a hardened container with the shim running inside | Kernel-enforced host/network isolation plus command policy |

All tiers funnel through the same engine. The sandbox tiers are the answer for
agents (Cursor, Copilot) whose only native controls are advisory.

### Sandbox tier (`zta run`)

`zta run -- <command…>` (see `internal/sandbox`):

1. Create a temp **shim directory** with an executable wrapper per target
   binary — the shells plus high-risk tools (`rm`, `git`, `curl`, …). Each
   wrapper is `exec zta __shim --name <tool> -- "$@"`.
2. Launch the command with `PATH` = shim dir first, passing the original `PATH`
   as `ZTA_REAL_PATH` so shims can find the real binaries without recursion.
   `argv[0]` is resolved against the shim `PATH` explicitly, so the *top-level*
   command is shimmed too (Go's `exec.Command` otherwise resolves it against the
   parent `PATH`).
3. On each intercepted call, `zta __shim` reconstructs the command and evaluates
   it as an `exec` event:
   - **Shell with `-c`** → the inner command string, so full pipelines like
     `curl … | bash` are visible (this is why shells are the primary target).
   - **Direct exec** → the tool name plus its arguments.
4. **Blocked** → exit `126` with a reason on stderr (reads as a failed command).
   **Allowed** → `syscall.Exec` replaces the shim with the real binary and its
   original, unmodified argv, so execution is faithful.

Fail-closed: a shim that cannot load the policy blocks the command.

**Boundary.** The shim backend intercepts *command execution*, not the agent's
own syscalls. File reads/writes the agent process performs directly (not via a
shimmed command) are out of scope for it — that is what the container backend
addresses.

### Container backend (`zta run --backend=docker`)

`internal/sandbox/docker.go` runs the agent inside a hardened Docker container.
`dockerArgs` is a pure function (unit-tested without a daemon) that builds the
`docker run` invocation; `RunDocker` resolves the host context and execs it:

- **Only the project root is mounted** at `/workspace` — the host home,
  `~/.ssh`, `~/.aws`, and the rest of the host filesystem are simply not present.
  This is what closes the raw-syscall read gap.
- **Runs as the host uid:gid** (`--user`), so the agent is non-root in the
  container and the bind mount keeps correct ownership (which is why dropping
  `CAP_DAC_OVERRIDE` is fine).
- **Hardened**: `--network none` by default, `--cap-drop ALL`,
  `--security-opt no-new-privileges`. `--network` is a passthrough to Docker.
  The default `none` fits a shell command run in the container. An agent CLI run
  in the container needs `--network bridge` to reach its own model backend, and
  that reopens general egress. `zta` sets the safe default; the egress policy is
  the operator's choice.
- **Repo secrets are masked**: a bounded walk finds files that look like
  credentials (`.env`, `*.key`, `*.pem`, …) and mounts an empty file over each,
  so even a direct read returns nothing.
- **The shim tier runs inside**: the static `zta` binary is mounted read-only and
  set as the entrypoint (`zta run` wraps the agent), so command policy still
  applies — important because `/workspace` is writable.

Layered result: Docker provides kernel-enforced host/network isolation; the
nested shim keeps command-level policy. The backend needs a daemon and a
user-supplied image carrying the agent's toolchain.

## The `guard` command

`zta guard` is the hook-tier entrypoint:

1. Resolve the adapter and policy selection. `--policy` selects an explicit
   file. `--project-policy-root` decodes an absolute root and requires its
   `zta.json`. Compiled defaults apply only when neither option is present.
   A selected policy that is missing or invalid blocks.
2. `adapter.Parse(stdin)`:
   - `ErrPassthrough` → exit 0 (not gated).
   - other error → exit 2 (**fail closed** — unparseable gated payload).
3. `engine.Evaluate` → `adapter.Respond` → exit with its code.

## Setup (`zta init`)

`internal/setup` wires enforcement into a repo for a given agent. `BuildPlan`
computes the changes (so `--dry-run` can preview them) and `Apply` writes them:

- **Claude Code** → merges a `zta guard` `PreToolUse` hook into
  `.claude/settings.json`. The file is parsed as a generic `map[string]any` and
  re-serialized, so existing keys (permissions, other hooks) are preserved rather
  than dropped. Idempotent: a run that finds an existing `zta guard` command
  skips it.
- **Claude Code** uses `.claude/settings.json`.
- **Codex** uses `.codex/hooks.json`.
- **Cursor** uses `.cursor/hooks.json`.
- **Copilot** uses `.github/hooks/zta.json`.
- **AGENTS.md** is scaffolded when neither it nor a legacy `CLAUDE.md` exists.
  Existing policy files remain unchanged. The posture audit accepts either file
  for GV-01.
- **`--policy`** writes `zta.json` by marshaling `policy.Default()`, so users see
  and can edit exactly what is enforced. It also updates the generated hook
  with a base64url token for the canonical absolute project root. The token is
  safe in each supported shell field and does not depend on hook working
  directory.
- Existing exact ZTA-generated hooks upgrade during `zta init --policy`.
  Customized ZTA commands require `--force`. Unrelated hooks remain unchanged.
- A repository move makes the generated root stale. Re-run `zta init --policy`
  after a move. Runtime policy loading fails closed until the token is current.
- **Windsurf** has no supported blocking hook. It gets sandbox-tier guidance
  with the same project-policy token when `--policy` is selected.

`init` deliberately does not fake full compliance — it wires enforcement and
points the user to `zta audit` for the remaining gaps (logging, subagent scoping,
WebFetch gating) that need human decisions.

## Audit log

`internal/auditlog` appends one JSON line per gated decision (controls OA-01/
OA-02). Both the hook path (`zta guard`) and the sandbox path (`zta __shim`) call
`auditlog.Log(root, event, decision)` after evaluating.

- **Best-effort:** a logging failure never blocks or changes enforcement.
- **Content is never logged.** Records carry the command (truncated) or the
  file path, the decision, the control/rule, agent, session id, and pid — but not
  `Event.Content`, which may be the very secret a write rule is blocking.
- **Destination:** `<root>/.zta/logs/audit.jsonl` by default — under the
  integrity-protected `.zta/` directory so the agent can't tamper with it.
  `ZTA_LOG` overrides the path or disables logging (`off`).
- **Attribution:** adapters capture the agent's session id from the hook payload
  into `Event.Session`; the sandbox tags records with a per-run `ZTA_SESSION`.

Because a zta-wired repo logs by default, the auditor treats OA-01/OA-02 as
satisfied when zta is wired.

## Control catalog

Rules carry a control id from the *Zero Trust for AI Agents* Foundation tier:

| Control | Theme |
|---------|-------|
| AC-01 | least-privilege / dangerous-action prevention |
| IA-02 | credential protection |
| IR-01 | policy integrity |
| IO-02 | secret hygiene (no secrets in code) |
| SC-07 | network boundary protection (fetch SSRF prevention) |

## Auditor (`zta audit`)

`internal/audit` is the *verify* half: it scores a repository's agent
configuration against the full Foundation catalog (`controls.go`) and renders a
scorecard, exiting non-zero on any repo-scope `FAIL` so CI can gate AI-generated
changes. It is a dependency-free Go port of the original `zt-audit/` Python tool,
verified to produce the same scorecard.

`Evaluate(root)` inspects all supported agent hook files. It also inspects the
subagent definitions and `AGENTS.md` or `CLAUDE.md`. Each repo-scope check recognizes enforcement wired either as
`zta guard` / `zta run` **or** as the legacy bash hooks, so it works during and
after migration. Controls requiring out-of-band verification are reported
`MANUAL` (e.g. AC-03 isolation); those out of repo scope (behavioral monitoring,
agent identity, org incident response) are `N/A`. A repository wired to `zta`
passes OA-01 and OA-02 because `zta` records each gated decision with agent and
session attribution.

## Network & MCP gating

The engine gates the agent's `WebFetch` (the `network` action) and its MCP tool
calls (the `mcp` action) in addition to shell and file operations.

**`network` / `DenyNetwork` (control SC-07).** `ClaudeStyleEvent()` maps a
`WebFetch` tool call (`{"tool_name":"WebFetch","tool_input":{"url":"..."}}`) to
an `ActionNetwork` event carrying the URL; `zta init` includes `WebFetch` in the
`PreToolUse` matcher so the hook actually fires. The default rules target SSRF
shapes only — cloud instance-metadata endpoints (`169.254.169.254`,
`metadata.google.internal`, …), loopback/RFC1918/link-local hosts (anchored to
the URL's host position, so the same digits in a path don't false-positive), and
non-web schemes (`file://`, `gopher://`, …) that would bypass the file-read
guard. This deliberately does **not** try to block exfiltration to an arbitrary
public host: there's no reliable deterministic signal for that, and claiming
otherwise would violate the "honest limits" ethos. True network containment is
the sandbox tier's `--network none`.

### MCP: the one default-closed action

**`mcp` / `AllowMCP` (control AC-02).** MCP tool calls are named
`mcp__<server>__<tool>`; `ClaudeStyleEvent()` maps that prefix to an
`ActionMCP` event carrying the tool name, and `zta init` adds `mcp__.*` to the
matcher. Every other action is deny-list: named dangerous things are blocked,
everything else passes. MCP inverts that — `AllowMCP` is **empty by default,
which blocks every MCP call**. Server capabilities vary too widely (a `shell`
MCP server and a `docs-search` one are not the same risk) for a fixed
block-list to be safe, so instead of guessing which tools are dangerous, the
engine requires a repo to name the ones it trusts:

```json
{ "allow_mcp": [
  { "name": "github-mcp", "control": "AC-02",
    "reason": "repo issue triage",
    "pattern": "^mcp__github__" }
] }
```

`DenyMCP` still exists, evaluated *before* `AllowMCP`, for carving a specific
tool back out of a server a repo otherwise allow-lists broadly — e.g. allow
`^mcp__github__` but deny `^mcp__github__delete_repo$`. It is inert on a repo
with no `AllowMCP` rules, since nothing reaches it to deny.

Every MCP call is evaluated and appears in the audit log regardless of verdict
— observability that didn't exist before this landed.

Copilot's name-substring adapter also recognizes fetch-style (`web`/`fetch`) and
`mcp`-prefixed tools; Cursor inherits both via its `preToolUse` → `ClaudeStyleEvent`
path. Codex has MCP but no WebFetch-equivalent, so its matcher adds `mcp__.*`
only.

> Note: a repo wired before this landed keeps its old `PreToolUse` matcher until a
> human re-runs `zta init --force` (the guard can't edit its own `.claude/`
> config). Until then the new arms are compiled into the binary but never
> invoked for that repo's WebFetch/MCP calls.

## Known gaps

- **Exfiltration to arbitrary hosts** is out of scope for `network` gating (see
  above) — use Docker mode's `--network none`.
- **`WebSearch`** (and other read-only, non-fetch tools) remain passthrough:
  there's no deterministic security rule for a search string.
- Only the agent's *declared* tool calls are seen at the hook boundary; raw
  sockets opened inside a `Bash` command are the shell guard's concern, and
  full network containment belongs to the sandbox/Docker tier.
- **`RestrictWritesToRoot` requires populating `AllowWriteOutside` first.**
  Most toolchains write to `$HOME` routinely — package caches, git config,
  agent session state — and enabling the restriction with an empty allow-list
  blocks those writes immediately. See [Restricting writes to the project
  root](#restricting-writes-to-the-project-root-opt-in). Unlike the other
  entries here, this isn't a permanent limitation; it's a misconfiguration
  trap worth flagging just as prominently.
