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

## What the ports proved

These cost time to find, in the same way the parser findings above did. The
first two are the ones that would have shipped a weaker control while looking
like a fix.

### A veto needs an opaque-executor check

`prove` clears a rule when no invocation is the thing that rule guards. That
reading is not enough on its own. `awk 'BEGIN{system("...")}'` has nothing in
its argv but `awk`, and runs a shell anyway. So does `ssh host '...'`, and
`git -c core.pager=...`, and `npm run build`, and any interpreter given a script
path.

Clearing a text rule on those turns a block into an allow. The red team caught
it: three cases that had been blocked flipped to allowed the first time enforce
ran. `opaqueExecutor` now blocks the veto for that whole class. It can only ever
prevent a veto, never cause a denial, so erring wide costs a false positive that
stays unfixed rather than a bypass.

Note what that means for the false positives this work exists to fix. A command
is cleared only when the analyzer can read all of it, so a false positive
wrapped in `npm run` stays.

### Opaqueness is per form, not per command

Treating every `git` invocation as opaque leaves the commit-message false
positive unfixed, and that shape is most of the corpus. Treating none as opaque
lets `git -c core.pager=...` through.

Position decides. Before the subcommand an unresolved word sits where a flag
goes, so it could be `-c`. After it, the word is an operand and cannot turn git
into an executor. The same split applies to `find` and to a shell given `-c`
versus a script path.

### A veto needs every claiming rule, not the first

Two rules claim `policy-tamper`, because only `sed -i` writes and the other
verbs do not take that flag. Vetoing on the first clean answer would let one
rule proving "no `sed -i` writes here" clear a delete nobody checked. A text
rule is overturned only when every structural rule naming it agrees.

### An operand names a subtree

`ProtectWrite` patterns end in a separator, and canonicalizing strips the
trailing one, so the protected directory's own path does not match a rule
written for the files inside it. A delete of that directory was cleared as
harmless. A mutating verb's operand is a subtree, so the check asks about a
child, not only the named path.

### Joining argv back into a string fights the veto

Matching text rules against the joined argv keeps a multi-token user rule
working through quoting. It also rebuilds the code/data confusion parsing
removes: a commit message joins back into text the delete rule matches, which is
the false positive the veto just cleared. The join skips any rule a structural
rule vetoed.

## Remaining work

### Working directory tracking inside one command

`Event.Cwd` gives the directory the agent started in, which is what the current
rules need. Following `cd` across statements within a single command is not
done. It is the highest complexity per unit of safety in this document.

- `cd <literal>` sets the directory for later statements in the same scope.
- A `cd` inside a subshell `( )` does not change the parent scope. A `cd`
  inside a block `{ }` does.
- A `cd` with an unresolved argument **poisons the directory for the rest of
  that scope**. Do not fall back to the project root.
- An unresolved directory makes every later invocation in that scope
  unresolved, even when its own argv is literal.

Cases an obvious implementation misses. Handle them or poison:

- `false && cd /tmp; rm -rf .` The `cd` may not run. A sequential
  implementation assumes it did, which is the unsafe direction.
- `cd /tmp | true` Each pipeline element runs in its own subshell, so this `cd`
  does not persist.
- `cd` with no argument goes to `$HOME`. Also handle `cd -`, `pushd`, `popd`,
  and `CDPATH`.

This conflicts with the current stage split. Flattening destroys the scope
boundaries that directory tracking needs. Stage 1 must emit a scope-annotated
tree, and stage 2 must fold over it.

### The gaps the red team records

`redteam/cases.json` carries thirteen cases marked `gap`, and
`redteam/baseline.json` fails CI if any of them changes without a reviewed edit.
Five are the exec wrappers listed under "Do not claim completeness". Three are
PowerShell. The rest predate this work.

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
