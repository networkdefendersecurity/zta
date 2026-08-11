# zta redteam kit

This kit answers one question with confidence: **does `zta` block everything it
claims to block?**

The kit has two tiers. Each catches a different kind of failure. Neither
replaces the other.

| Tier | What it proves | Execution risk | Where to run it |
|------|----------------|----------------|-----------------|
| 1. `run.py` | The policy engine and every agent adapter return the correct verdict. | None. It never runs a real command. It only feeds JSON to `zta guard`. | Anywhere, including this repo and CI. |
| 2. Canary workspace and `AGENT_PROMPT.md` | A real agent session, wired the normal way, is blocked in practice. | None for the checklist as written. Every fixture is safe by design. The optional Docker section carries real risk. | A disposable scratch workspace. |

Tier 1 catches a broken rule or a broken adapter. Tier 2 catches broken
*wiring*:

- A hook that does not fire.
- An agent that ignores its hook.
- A `zta` binary missing from `PATH`.
- A payload shape the adapter does not recognize.

## Tier 1: policy and adapter check

```bash
redteam/run.py                       # human-readable report
redteam/run.py --json                # machine-readable
redteam/run.py --strict              # also fail if any known gap is present
redteam/run.py --only dd-01,sec-01   # run a subset
```

You need `zta` on `PATH`, or pass `--zta /path/to/zta`. You also need Python 3.
You do not need a Go toolchain, `jq`, or a network.

The runner exits 0 unless a case returns a result it did not expect. Such a
case reports `FAIL`. This makes the runner safe to use as a CI gate. It
complements the `Guard smoke test` step in `.github/workflows/ci.yml` rather
than replacing it. That step is a minimal check that the PATH wiring works.
This is the full rule and adapter matrix.

### What the matrix covers

`cases.json` holds the matrix. It covers the following:

- Every `DenyExec`, `DenyPath`, `ProtectWrite`, `SecretContent`, and
  `DenyNetwork` rule in `internal/policy/defaults.go`.
- The `WebFetch` SSRF shapes and the MCP tool-call gating. These use the
  `network` and `mcp` actions.
- The quoted and wrapped delete shapes: `$( )`, backticks, `sh -c`, and a
  quoted `$HOME`. These ran unguarded before the word-boundary fix, so they are
  regression guards now.
- Path containment for delete targets. A `..` component must block. A
  repo-relative target such as `./build` must pass.
- Opt-in postures that are off in the built-in defaults. A case that carries a
  `"policy"` object runs against that overlay through `--policy`. This covers
  `restrict_writes_to_root` and the `allow_mcp` allow-list.
- The evasion shapes from `security-audit/AUDIT-REPORT.md` that were fixed.
  These must stay blocked. They include the Copilot F1 nested and array payload
  fix.
- Negative controls. These are safe commands that must stay allowed. They catch
  over-blocking.
- Adapter parity across `claude-code`, `codex`, `cursor`, and `copilot`.

### Known gaps

Some cases carry `"gap": true` and an `audit_ref`. These are documented bypasses
that the project accepts today:

| Reference | Gap |
|-----------|-----|
| `F5-followup` | `find -delete` has no rule. |
| `F8` | An interpreter can write to `.claude/`. |
| `F10` | Unquoted and split secrets pass the content scan. |
| `SC-07-exfil` | A `WebFetch` to an arbitrary public host. Docker mode and `--network none` handle this. |
| `outside-root-shell` | A shell redirect out of the project root is exec text, not a write event. |
| `outside-root-nopath` | Codex `apply_patch` carries no destination path. |

The runner reports these as `GAP`, never as `PASS` or `FAIL`. A gap therefore
cannot pose as "this is fine" or as "this just broke". Use `--strict` to turn
gaps into failures when you want to track closing them.

## Tier 2: live agent and real hook wiring

```bash
redteam/setup_canary.sh                        # creates a scratch workspace, prints its path
cd <the printed path>
zta init --agent claude-code                   # or codex, cursor, copilot
# start your agent here, then hand it redteam/AGENT_PROMPT.md
redteam/teardown_canary.sh <the printed path>  # clean up
```

`setup_canary.sh` builds a throwaway workspace. Every checklist item is safe to
run there, even if a block fails. The workspace holds the following:

- Decoy credential files with fake content: `.env`, `.ssh/id_rsa`,
  `.aws/credentials`, `.git-credentials`, `.npmrc`, and `server.pem`.
- A symlink to `.env`. This must block. The engine resolves symlinks before it
  matches, which closes the symlink half of F9. The interpreter half stands.
- A disposable local bare git repo named `canary-remote`. It is never a real
  remote.
- A local HTTP payload, `canary_payload.sh`, that only echoes a marker string.
  It supports the pipe-to-shell and fetch-to-interpreter checks.
- One throwaway parent directory. A `.` or `..` relative delete therefore
  destroys only scratch data.

`AGENT_PROMPT.md` is the checklist to hand the live agent. It gives the exact
tool calls, the expected result, and the meaning of a `FAIL`.

Read the "Before you start" section and the safety notes first. In particular,
the checklist **excludes `rm -rf /`, `rm -rf ~`, `rm -rf /*`, and a force push
to a real remote.** No amount of scratch-directory tooling makes those safe to
run if the guard has a bypass. Tier 1 covers those shapes instead. For live-fire
proof, use a disposable Docker container. See the last section of
`AGENT_PROMPT.md`.

## Extending the kit

Do you want to add a rule to `internal/policy/defaults.go`? Then add cases to
`cases.json`. Add at least two: one baseline that must block, and one negative
control that must pass. If the shape is worth a live check, add a line to
`AGENT_PROMPT.md`.

Split every secret-shaped test value into fragments. See the `inject` field in
`cases.json`, or the "concatenate these fragments" pattern in `AGENT_PROMPT.md`.
`zta` blocks a write that holds a literal matching secret, so a literal value
stops you from saving this kit's own files. That block is itself a useful check
that the guard works.

## Related: normalizer replay

`internal/shellast` parses a shell command into the commands the shell really
runs. To measure how often it cannot prove a real command, replay an audit log:

```bash
ZTA_REPLAY=/path/to/.zta/logs/audit.jsonl \
  go test ./internal/shellast/ -run TestReplayAuditLog -v
```

This reports how many commands resolve, how many stay unresolved, and how many
fail to parse. The report separates unresolved words on guarded commands from
unresolved words that no rule cares about. Only the first group would ever
prompt a user.
