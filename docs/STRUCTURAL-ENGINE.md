# Structural command analysis: status and remaining work

This document hands off an unfinished change. Read it before you extend
`internal/shellast` or make it drive decisions.

Read [`ARCHITECTURE.md`](ARCHITECTURE.md) first. The section
"Structural command analysis" describes what the package does today. This
document describes what it does **not** do yet, and what the work so far proved.

## Why the package exists

The exec rules match text. A regular expression has no concept of a command
name, a flag, or an operand. Two defect classes follow, and they are not
independent bugs:

1. A rule cannot tell code from data, so it matches inside a quoted commit
   message.
2. A rule cannot see into `sh -c` or `$( )`, so it misses wrapped commands.

Both were measured, not theorized. `dd` inside the word `add` matched a tamper
rule, and a negated character class bridged 700 characters of prose to reach a
path. In the other direction, `sh -c 'rm -rf /'` and `$(rm -rf /)` ran unguarded
in every release up to v0.4.0.

Each new pattern trades a bypass for a false positive, or the reverse. Parsing
the command removes the trade.

## Status

**The structural rules decide, alongside the text rules.** `internal/shellast`
parses a command into the list of commands the shell will run, and
`internal/engine` applies `policy.DenyCommand` rules to that list. A structural
rule can add a deny the text missed, and can overturn a text deny it
affirmatively proved wrong. `destructive-delete` and `policy-tamper` are ported.

**Three modes.** `structural` is `enforce` by default. `shadow` runs the rules
and records both engines' opinions in the audit log without moving a verdict.
`off` skips them. `ZTA_STRUCTURAL` overrides the policy file, and
`disable_rules` switches off any rule by name.

**`Ask` exists.** A delete whose target cannot be read, such as `rm -rf "$T"`,
goes to a human. Where no human is reachable it degrades to a deny, never to an
allow.

**Also done.** Working-directory tracking through `Event.Cwd`, path resolution
shared with the file gate in `internal/pathgate`, redirect targets reaching the
write checks, and fuzzing of both the parser and the two engines against each
other.

**Not started.** Tracking `cd` across statements within one command, and a
PowerShell parser. Both stay deliberate gaps; see the last two sections.

## What the work proved

These findings cost real time to discover. Do not re-derive them.

### `expand.Literal` fails open. Do not use it alone.

`mvdan.cc/sh/v3/expand` renders `"$HOME"` against an empty environment as the
empty string, and it returns **no error**. A design that expands first and
trusts the output converts "cannot prove this path" into "this path is empty
and harmless", on the most dangerous command in the corpus.

Word rendering therefore runs two passes, and the order carries the safety.
Pass 1 scans the parse tree and poisons on any expansion. Pass 2 calls
`expand.Fields` on survivors only.

Use `Fields`, not `Literal`. `Literal` does not unescape: it renders `\rm` as
`\rm`, which defeats an `argv[0] == "rm"` check and would silently reopen audit
finding F5. `Fields` unescapes and decodes ANSI-C `$'...'` quoting correctly.

### An erroring environment is impossible

The original design called for "a config whose environment lookup errors, so
any expansion reaching it is a bug". `expand.Environ` cannot express that. Its
`Get` returns a value and has no error return.

`sentinelEnv` is the workable version. It records the name of any variable the
expander asks for. It exempts `IFS` and `PWD`, because the expander consults
both on **every** word regardless of content. A first attempt without those
exemptions flagged every word and failed twenty tests. The structural scan stays
authoritative; the sentinel only catches a scan that missed something.

### A closed type switch over a third-party AST is a standing bug

`command()` dispatches on node type. A node kind it does not name contributes
nothing, and "no invocation" reads downstream as "nothing to check". That is a
silent allow.

`sweep()` walks the tree a second time and poisons every `CallExpr` the
structured pass never visited. Keep it. It is the mechanism that makes the
invariant hold without trusting the switch to be complete.

### `xargs` is not a wrapper

`sudo`, `env`, and `timeout` run the command in their trailing arguments.
`xargs`, `script`, and `parallel` look the same and are not: they build argv
from stdin. `echo / | xargs rm -rf` has no target in the command text.
Unwrapping it produces a bare `rm -rf` with no operand, which reads as
harmless. Poison these instead.

### Decisions taken during implementation

- **Tilde is unresolved.** `~` depends on `$HOME`, and this package reads no
  environment. The resolver layer knows the real home and should expand it
  there. This is why `rm -rf ~/data` does not resolve today.
- **The parser uses the bash variant.** A stricter variant rejects valid bash,
  and a rejected parse fails closed, so a strict variant blocks real work.
- **`Unresolved` is the zero value.** A test pins this. If `Resolved` were zero,
  every unset field would claim to be a proven empty string.

## Measured ask rate

Replaying 425 real commands from this repo's own audit log:

```
usable commands: 380        (45 excluded: clipped by the old 512-byte log cap)
  fully resolved:                294   77.4%
  unresolved, unguarded command:  79   20.8%   no rule guards these
  unresolved, GUARDED command:     7    1.8%   <- would prompt
  parse errors:                    0    0.0%
```

Reproduce with:

```bash
ZTA_REPLAY=/path/to/.zta/logs/audit.jsonl \
  go test ./internal/shellast/ -run TestReplayAuditLog -v
```

Two cautions about this number.

**A first run reported 9.2% parse errors. That was an artifact.** The audit log
capped `command` at 512 bytes, and a command cut mid-heredoc does not parse. The
cap is now 4096. The harness also skips records that end in the clip marker.
Never report a parse rate from a log written before that change.

**1.8% is an upper bound.** The harness counts an unresolved word on any guarded
command name. Six of those seven are `git commit -m "$(cat <<'EOF' ...)"`, which
counts only because `git` is guarded for the force-push rule. A commit message
operand is not a position that rule guards. A per-rule position model would push
this below one percent.

The corpus is one Go repository. A project whose normal workflow deletes files
would stress this far harder. Measure again there before trusting the number.

## Remaining work, in order

### 1. Working directory tracking

`rm -rf .` means nothing until you know the directory. Hold a current path and
fold it over the statement list.

- `cd <literal>` sets the directory for later statements in the same scope.
- A `cd` inside a subshell `( )` does not change the parent scope. A `cd`
  inside a block `{ }` does.
- A `cd` with an unresolved argument **poisons the directory for the rest of
  that scope**. Do not fall back to the project root.
- An unresolved directory makes every later invocation in that scope
  unresolved, even when its own argv is literal.

Cases the original design missed. Handle them or poison:

- `false && cd /tmp; rm -rf .` The `cd` may not run. A sequential
  implementation assumes it did, which is the unsafe direction.
- `cd /tmp | true` Each pipeline element runs in its own subshell, so this `cd`
  does not persist.
- `cd` with no argument goes to `$HOME`. Also handle `cd -`, `pushd`, `popd`,
  and `CDPATH`.

Note this conflicts with the current stage split. Flattening destroys the scope
boundaries that directory tracking needs. Stage 1 must emit a scope-annotated
tree, and stage 2 must fold over it.

### 2. Path resolution

Reuse what exists. `internal/engine/engine.go` already has `resolvePath`,
`resolveRoot`, `evalSymlinks`, and `withinProject`. Do not write a second copy.
Move them to a shared package so the shell gate, the file gate, and the MCP gate
all call the same code. A divergence between gates moves the bypass next door
rather than closing it.

Redirect targets must reach the same checks. `> /etc/hosts` is a write, and it
never appears in argv.

### 3. The `Ask` outcome

This is the largest piece and it is cross-cutting. `policy.Decision` is
`{Allow bool, ...}`. A third state ripples through:

- every adapter's `Respond(stdout, stderr, d) int` and the exit code each agent
  expects,
- the audit log schema,
- `redteam/run.py`, which maps `want: "block"` to exit 2 and `want: "allow"` to
  exit 0, and has no way to express `Ask`.

Two rules for it:

**Deny when no human is reachable.** In a headless or auto-approving harness
there is nobody to ask. If `Ask` degrades to `Allow` there, a prompt-injected
agent moves `rm -rf /` from Deny to Allow by writing `T=/; rm -rf "$T"`.

**Log the reason on every Ask.** A rise in one reason is an attack signal, not
noise.

### 4. Port rules to structural predicates

Port `destructive-delete` and the tamper rule first. They are the two the regex
form gets wrong in both directions.

`deny_exec` compatibility needs design, not assertion. The README's own example
rule, `terraform[[:space:]]+apply`, matches a command string. Applied to a
single argv element it matches nothing. Every multi-token user rule would stop
firing, and it would stop silently. Decide whether to match the joined argv, to
version the rule format, or to keep both paths.

## Things deliberately not done

- **Constant propagation of shell variables.** `X=./build; rm -rf $X` is visible
  in the tree and tempting to resolve. Doing it correctly needs a model of
  reassignment, subshell scope, `export`, `readonly`, and arrays. A bug in that
  model converts an Ask into an Allow. Unresolved is safe by construction.
- **Glob expansion.** A glob expands against directory contents at run time.
  Reading the directory races the shell and changes the answer. `rm -rf ./build/*`
  stays unresolved on purpose.
- **A PowerShell parser.** `mvdan.cc/sh` cannot parse PowerShell. Decide the
  behavior explicitly rather than letting POSIX-shaped rules pretend to cover it.
- **Detecting payloads inside project files.** `npm run build` hides its payload
  in `package.json`. Parsing raises the floor. It does not build a cage. Docker
  mode is the control for that threat.

## Do not claim completeness

Unwrapping `sh -c` closes one bypass. "Things that execute other things" has no
closed set:

```
ssh host 'rm -rf /'          docker run -v /:/host alpine rm -rf /host
find . -exec rm -rf {} +     awk 'BEGIN{system("rm -rf /")}'
git -c core.pager='sh -c "..."' log
```

Add these to `redteam/cases.json` as `GAP` cases with an explicit expected
result. A gap that is written down is a known limit. A gap that is not is a
false claim.
