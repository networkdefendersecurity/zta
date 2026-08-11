# zta — guardrails for AI coding agents

`zta` is a tiny, single-file tool that stops an AI coding agent from doing
dangerous things in your project **before** they happen. It works with Claude
Code, Codex, Cursor, and GitHub Copilot, and needs no cloud account, API key, or
configuration to get started.

It blocks things like:

- 🗑️ **Destructive commands** — `rm -rf /`, wiping your repo, force-pushing over history
- 🔑 **Secret leaks** — reading `.env` / SSH keys, or writing API keys into your code
- 🌐 **Remote code execution** — `curl … | bash` and similar
- 🛡️ **Tampering** — the agent editing its own guardrails

Unlike "be careful" notes in a prompt (which a model can ignore), `zta` enforces at
the **tool-call boundary**: a real check that runs the instant the agent tries an
action and can say no.

> Think of it as a seatbelt, not an armored car — it catches the common, costly
> mistakes. For a fully untrusted agent, pair it with Docker mode (below).
> See [Honest limits](#honest-limits).

---

## Quick start (about 2 minutes)

**1. Install it.** Easiest is to download a prebuilt binary from the
[Releases](../../releases) page:

```bash
chmod +x zta_linux_amd64
sudo install -m755 zta_linux_amd64 /usr/local/bin/zta
zta version                                   # confirm it's installed
```

Or build from source (needs [Go](https://go.dev/dl/) 1.26+):

```bash
git clone https://github.com/networkdefendersecurity/zta.git
cd zta
go build -o zta ./cmd/zta
sudo install -m755 zta /usr/local/bin/zta    # put it on your PATH
zta version                                   # confirm it's installed
```

**2. Turn it on in your project.** From your repo, run one command:

```bash
cd ~/my-project
zta init               # wires the guard into your agent + adds a CLAUDE.md
```

That's it — your agent is now guarded. `zta init` defaults to Claude Code; for the
others use `zta init --agent codex` (or `cursor`, `copilot`). It's safe to re-run
and won't overwrite your existing settings.

**3. Confirm it's working.** Send `zta` a dangerous command and watch it refuse:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | zta guard --agent claude-code; echo "exit=$?"
```

You should see a `blocked by policy` message and `exit=2` (2 = blocked). A safe
command like `npm test` would print `exit=0`.

> **Heads up:** the agent runs `zta` by name, so the binary must stay on your
> `PATH`. If it's missing, the guard silently does nothing — run `zta version` to
> check, and keep `zta audit .` in your CI.

---

## Upgrading

`zta` is a single binary, so upgrading is a drop-in swap — releases are additive,
with no breaking changes or config migration. Your existing wiring keeps working
because the hook it installs (`zta guard --agent <name>`) is stable across
versions, so **you don't need to re-run `zta init`** to keep your current
coverage. The exception is when a release starts gating a *new tool*: the set of
tools the hook fires on lives in your agent's config, so picking up new coverage
means re-wiring with `--force` (see the notes below).

> **That's a claim about wiring, not about policy fields you opt into.**
> `allow_mcp` and `restrict_writes_to_root` are default-closed / stricter than
> the rest of the policy, and each needs a companion allow-list populated
> before you flip it on — see [Customizing what's
> blocked](#customizing-whats-blocked). Enabling `restrict_writes_to_root`
> with an empty `allow_write_outside` blocks routine writes (package caches,
> git config, agent session state) immediately.

**Prebuilt binary:** download the new version for your platform from
[Releases](../../releases), replace the old one on your `PATH`, and confirm:

```bash
zta version                     # should print the new version
sha256sum -c SHA256SUMS         # optional: verify the download
```

**From source:**

```bash
git pull && go build -o zta ./cmd/zta
sudo install -m755 zta /usr/local/bin/zta
```

> **Copilot only:** if you wired Copilot before v0.2.1, force a rewrite to pick up
> the shell-keyed (`bash`/`powershell`) hook — a plain `zta init` skips an
> already-wired repo:
> ```bash
> zta init --agent copilot --force
> ```

> **WebFetch & MCP (v0.4.0):** engine-level gating of `WebFetch` (SSRF shapes) and
> MCP tool calls was added in v0.4.0. If you wired a repo before then, the new
> binary won't see those calls until you widen the hook matcher by re-wiring:
> ```bash
> zta init --agent claude-code --force   # or codex
> ```
> Upgrading the binary alone is enough for all pre-existing shell/file coverage;
> this `--force` step only affects the newly-added WebFetch/MCP tools.

> **Security fix. Upgrade recommended.** Earlier releases did not block a broad
> `rm -rf` inside quotes or a command substitution. These forms all ran
> unguarded: `sh -c 'rm -rf /'`, `$(rm -rf /)`, the backtick form, and
> `rm -rf "$HOME"`. The rule anchored on a set of separator characters. That set
> did not include quotes or parens, at either end of the match. The rule
> therefore did not recognize the wrapped forms. The rule now anchors on word
> boundaries. Replace the binary to get the fix. You do not need to re-wire.
>
> A repo with its own `deny_exec` in `zta.json` **replaces** the built-in set,
> because a policy file overrides one whole rule set at a time. Such a repo does
> not get this fix automatically. Run `zta init --policy --force` to re-scaffold.
> You can also copy the current `destructive-delete` pattern into your file.

---

## How it works (30 seconds)

`zta init` adds a small hook to your agent's config (for Claude Code, a
`PreToolUse` hook in `.claude/settings.json`). Every time the agent wants to run a
command or touch a file, the hook asks `zta`, which checks it against a built-in
security policy and allows or blocks it. The policy is **baked into the binary**,
so it's safe out of the box with zero setup.

```mermaid
flowchart TD
    HOOK["Hook tier<br/>agent calls zta guard"] --> ADAPTER["internal/adapter<br/>parses hook payload"]
    SANDBOX["Sandbox tier<br/>zta run, shim or docker"] --> SANDBOXPKG["internal/sandbox<br/>wraps each command"]
    ADAPTER --> EVENT["policy.Event<br/>action, command, path, url"]
    SANDBOXPKG --> EVENT
    EVENT --> ENGINE["internal/engine<br/>evaluate, first match wins"]
    POLICY["internal/policy<br/>6 rule sets"] --> ENGINE
    ENGINE --> ALLOW["allow<br/>exit 0, command runs"]
    ENGINE --> BLOCK["block<br/>exit 2 or 126, reason"]
    ALLOW --> AUDIT["internal/auditlog<br/>.zta/logs/audit.jsonl"]
    BLOCK --> AUDIT
```

There are three ways to wire it up, depending on your agent:

| Mode | Command | When to use |
|------|---------|-------------|
| **Hook** *(recommended)* | `zta init` | Claude Code, Codex, Cursor, Copilot — the agent calls `zta` on every action |
| **Sandbox** | `zta run -- <agent>` | Any CLI agent, even ones with no hooks |
| **Container** | `zta run --backend=docker --image=<img> -- <agent>` | Strongest isolation (needs Docker), e.g. `zta run --backend=docker --image=node:20 -- claude` |

---

## Everyday use

After `zta init`, **just use your agent normally** — `zta` runs invisibly and only
speaks up to block something, showing the agent a clear reason so it can adjust.

**Run any agent through the sandbox** (no hook setup needed):

```bash
zta run -- aider           # or codex, cursor-agent … even: zta run -- bash
```

**See what's allowed vs blocked.** Every decision is logged as one line to
`.zta/logs/audit.jsonl` in your project (it records the command/path, **never**
secret contents). Watch them stream in with `zta log`, which tails the log live
by default:

```bash
zta log                # follow decisions live (tail -f style)
zta log --blocked      # only what was blocked (or --allowed)
zta log --no-follow    # print recent decisions and exit
zta log -n 50          # show the last 50 first;  --json for raw JSONL
```

Each line reads `time · DECISION · action · command/path`, with the
`[control/rule]` that fired shown on blocks.

**Check your setup is solid** (great as a CI step):

```bash
zta audit .                # scores your config and fails if it isn't guarded
```

---

## Customizing what's blocked

The defaults already cover the common dangers — no config needed:

| Blocks | Examples |
|--------|----------|
| Destructive deletes & remote code | `rm -rf /`, `curl … \| bash` |
| Credential access | reading `.env`, SSH keys, `.aws/credentials` |
| Secrets in code | committing API keys, tokens, private keys |
| Tampering | writing to `.claude/`, `.zta/`, `.git/`, or the active `--policy` file itself |
| Web-fetch SSRF | fetching `169.254.169.254` (cloud metadata), `localhost`/private IPs, `file://` URLs |
| MCP tool calls | **every call, until you allow-list a server** (see below) |

Beyond shell commands and file access, the guard also gates the agent's
**`WebFetch`** (blocking the SSRF shapes above) and every **MCP** tool call
(`mcp__*`). MCP is the one exception to "deny-list, nothing blocked out of the
box": server capabilities vary too widely to guess which tools are dangerous,
so `zta` blocks all of them until you name the ones you trust with an
`allow_mcp` rule:

```json
{ "allow_mcp": [
  { "name": "github-mcp", "control": "AC-02",
    "reason": "repo issue triage",
    "pattern": "^mcp__github__" }
] }
```

`deny_mcp` still works for carving one tool back out of a server you otherwise
allow broadly (e.g. allow `^mcp__github__` but deny the delete-repo tool).

To add your own rules, create a `zta.json` (start one with `zta init --policy`) and
pass it with `--policy`. Once wired in, that file is itself write-protected — the
agent can't edit it to loosen its own rules, since the guard blocks a write to
the same path it was launched with. Each rule is just a name + a regex. For
example, to block `terraform apply`:

```json
{ "deny_exec": [
  { "name": "no-terraform-apply", "control": "AC-01",
    "reason": "infra changes go through CI",
    "pattern": "(?i)terraform[[:space:]]+apply" }
] }
```

### Confining writes to the repo (opt-in)

The rules above are a deny-list: named dangerous things are blocked, everything
else passes. For file **writes** you can flip that around and allow only the
project tree:

```json
{ "restrict_writes_to_root": true }
```

Every write whose destination resolves outside the project root is then denied.
Paths are canonicalized first, so `../` traversal and symlinks don't get around
it. Notably this also closes writes to your **global** agent config
(`~/.claude/settings.json` — how the guard itself is wired), which the
repo-scoped tamper rules never covered.

It's off by default because it's stricter than the rest of the policy and would
break repos that rely on writing outside the tree. `allow_write_outside` holds
the exceptions — `/tmp`, `/var/tmp`, and `~/.claude/plans/` by default. Widen it
for your repo, but keep the patterns tight: unlike every other rule set, these
*weaken* the policy, and a pattern like `.*` silently turns the restriction off.

Read this alongside [Honest limits](#honest-limits) — it covers writes the agent
declares through a write tool, which is not every write it can make.

---

## Honest limits

`zta` is a strong, deterministic guardrail — not a bulletproof sandbox. Be
clear-eyed about what it does and doesn't do:

- It matches **common command shapes**, not every possible trick. A determined
  model can reach for an interpreter (`perl -e unlink`) or an obscure variant.
- The **sandbox (shim) mode is a guardrail, not a cage.** It runs as you, so an
  actively-malicious or prompt-injected agent can step around it. For that threat,
  use **`--backend=docker`**, which the operating system enforces.
- The **hook mode relies on the agent honoring its hooks** (Claude Code, Codex,
  Cursor, and Copilot do today).
- **Web-fetch gating covers SSRF shapes** (metadata endpoints, internal
  addresses, non-web schemes), **not** exfiltration to an arbitrary public host —
  there's no reliable deterministic signal for that, so it's left to the sandbox
  tier's `--network none`. Likewise, only the agent's *declared* `WebFetch`/MCP
  tool calls are seen; a raw socket opened inside a `Bash` command is the shell
  guard's job, and true network containment belongs to Docker mode.
- **`restrict_writes_to_root` covers declared write tools**, not every write.
  It sees a write only when the agent hands over a destination path — Claude's
  `Write`/`Edit`/`NotebookEdit` and the equivalents. A redirect inside a `Bash`
  command (`echo x > ~/.bashrc`) is judged as shell text by the exec rules, and
  Codex's `apply_patch` carries no destination path at all, so neither reaches
  the check. Both are tracked as `GAP` cases in `redteam/cases.json`. For a real
  filesystem boundary, use `--backend=docker`.

Bottom line: `zta` stops the expensive accidents and most bad behavior. Pair it
with Docker mode and good repo hygiene for anything you don't fully trust.

---

## Requirements & notes

- **To build:** Go 1.26+. **To run:** the binary is static and dependency-free.
- Hook mode works on Linux, macOS, and Windows; **sandbox mode is Unix-only**.
- Full design notes: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

### bash vs. PowerShell (Windows)

The `zta` binary is cross-platform and the hook enforcement fires the same way in
both shells. The difference is in **what gets caught**:

| | bash / zsh (Linux, macOS, WSL) | PowerShell (native Windows) |
|---|---|---|
| `zta init` / `zta guard` (hook tier) | ✅ | ✅ |
| `zta run` (sandbox / Docker tier) | ✅ | ❌ Unix-only |
| Secret scanning & `force-push` rules | ✅ | ✅ (shell-agnostic) |
| Destructive / remote-code rules | ✅ | ⚠️ tuned for POSIX syntax — `Remove-Item -Recurse -Force`, `iwr … \| iex` and other PowerShell-native forms are **not** matched yet |

**Recommendation:** on Windows, run your agent under **WSL or Git Bash** for full
coverage. A native PowerShell session still gets hook enforcement, secret
scanning, and the git/tamper guards, but the default destructive-command rules
assume bash syntax, so it's the weaker setup.

## Development

```bash
go test ./... && go vet ./... && gofmt -l .    # gofmt should print nothing
```

CI runs tests, vet, cross-compile, `zta audit`, and a guard smoke-test on every PR.

To check that everything the policy is supposed to block is actually
blocked — every rule, every evasion shape from the security audit, every
adapter, plus a live-agent checklist against a real hook — see
[`redteam/README.md`](redteam/README.md).

Tag `vX.Y.Z` to publish binaries.

v0.1 — derived from Anthropic, *Zero Trust for AI Agents* (2026). Control mappings
are advisory.
