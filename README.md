# zta: guardrails for AI coding agents

`zta` stops an AI coding agent from doing dangerous things in your project. It
checks each action before the action runs. It works with Claude Code, Codex,
Cursor, and GitHub Copilot. It needs no cloud account, no API key, and no
configuration.

`zta` blocks actions such as these:

- 🗑️ **Destructive commands.** `rm -rf /`, a wipe of your repo, or a force push over history.
- 🔑 **Secret leaks.** A read of `.env` or an SSH key. A write of an API key into your code.
- 🌐 **Remote code execution.** `curl … | bash` and similar shapes.
- 🛡️ **Tampering.** The agent edits its own guardrails.
- 🔌 **Unapproved MCP servers.** Every MCP tool call, until you approve the server.

A prompt can tell an agent to be careful. The agent can ignore the prompt.
`zta` checks at the tool-call boundary instead. The check runs at the moment
the agent tries an action, and it can refuse.

> `zta` is a seatbelt, not an armored car. It stops the common and costly
> mistakes. For an agent you do not trust, add Docker mode. Read
> [Honest limits](#honest-limits) first.

---

## Quick start

This takes about two minutes.

**1. Install the binary.** Download a prebuilt binary from the
[Releases](../../releases) page:

```bash
chmod +x zta_linux_amd64
sudo install -m755 zta_linux_amd64 /usr/local/bin/zta
zta version                                  # confirm the install
```

To build from source, install [Go](https://go.dev/dl/) 1.26 or later:

```bash
git clone https://github.com/networkdefendersecurity/zta.git
cd zta
go build -o zta ./cmd/zta
sudo install -m755 zta /usr/local/bin/zta    # put it on your PATH
zta version
```

**2. Turn it on.** Run one command in your repo:

```bash
cd ~/my-project
zta init          # wires the guard into your agent and adds an AGENTS.md
```

Your agent is now guarded. `zta init` uses Claude Code by default. For another
agent, use `zta init --agent codex`, or `cursor`, or `copilot`. The command is
safe to run again. It does not overwrite your settings.

**3. Confirm it works.** Send `zta` a dangerous command:

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | zta guard --agent claude-code; echo "exit=$?"
```

You get a `blocked by policy` message and `exit=2`. Exit code 2 means blocked.
A safe command such as `npm test` prints `exit=0`.

> **Keep the binary on your PATH.** The agent runs `zta` by name. If the binary
> is missing, the guard does nothing and says nothing. Run `zta version` to
> check. Add `zta audit .` to your CI.

---

## Upgrading

`zta` is one binary. To upgrade, replace it.

Your wiring keeps working, because the hook command
(`zta guard --agent <name>`) does not change between versions. You do not need
to run `zta init` again to keep your current coverage.

There is one exception. Your agent config holds the list of tools the hook fires
on. When a release starts to guard a *new tool*, you must re-wire to pick up
that coverage. The version notes below say when this applies.

**Prebuilt binary:** download the new version, replace the old one on your
`PATH`, then confirm:

```bash
zta version                     # prints the new version
sha256sum -c SHA256SUMS         # optional: verify the download
```

**From source:**

```bash
git pull && go build -o zta ./cmd/zta
sudo install -m755 zta /usr/local/bin/zta
```

### Version notes

**Security fix: quoted and wrapped deletes.** Earlier releases did not block a
broad `rm -rf` inside quotes or a command substitution. These forms all ran
unguarded:

```
sh -c 'rm -rf /'      $(rm -rf /)      `rm -rf /`      rm -rf "$HOME"
```

The rule anchored on a set of separator characters. That set held no quote or
paren character, at either end of the match. The rule therefore did not see the
wrapped forms. The rule now anchors on word boundaries. **Replace the binary to
get this fix.** You do not need to re-wire.

The same release changed which delete targets count as broad. `rm -rf ./build`
and `rm -rf ./dist` now pass, because they stay inside your project. Any target
with a `..` path component is blocked, because it leaves your project.

**MCP is now closed by default.** This is a breaking change. `zta` blocks every
MCP tool call until you name the servers you trust. See
[MCP tool calls](#mcp-tool-calls). If your agent uses MCP, add an `allow_mcp`
rule before you upgrade.

**Policy files do not receive rule fixes.** A repo with its own `deny_exec` in
`zta.json` **replaces** the built-in set. A policy file overrides one whole rule
set at a time. Run `zta init --policy --force` to re-scaffold, or copy the
current rule into your file.

**Copilot wired before v0.2.1.** Force a rewrite to pick up the shell-keyed hook.
A plain `zta init` skips a repo that is already wired:

```bash
zta init --agent copilot --force
```

**Repos wired before v0.4.0.** v0.4.0 added gating for `WebFetch` and MCP tool
calls. Your agent config decides which tools the hook sees, so re-wire to widen
it:

```bash
zta init --agent claude-code --force   # or codex
```

A binary swap alone covers every shell and file rule. This step only adds the
WebFetch and MCP tools.

---

## How it works

`zta init` adds a small hook to your agent config. For Claude Code, this is a
`PreToolUse` hook in `.claude/settings.json`. The agent then asks `zta` before
it runs a command or touches a file. `zta` checks the request against a security
policy and returns allow or block. The policy is built into the binary, so the
tool is safe with no setup.

A recognized hook call must contain the fields that its operation requires.
Malformed calls block instead of becoming empty allowed events. Unknown tools
remain outside the policy and pass through.

```mermaid
flowchart TD
    HOOK["Hook tier<br/>agent calls zta guard"] --> ADAPTER["internal/adapter<br/>parses hook payload"]
    SANDBOX["Sandbox tier<br/>zta run, shim or docker"] --> SANDBOXPKG["internal/sandbox<br/>wraps each command"]
    ADAPTER --> EVENT["policy.Event<br/>action, command, path, url"]
    SANDBOXPKG --> EVENT
    EVENT --> ENGINE["internal/engine<br/>evaluate, first match wins"]
    POLICY["internal/policy<br/>8 rule sets"] --> ENGINE
    ENGINE --> ALLOW["allow<br/>exit 0, command runs"]
    ENGINE --> BLOCK["block<br/>exit 2 or 126, reason"]
    ALLOW --> AUDIT["internal/auditlog<br/>.zta/logs/audit.jsonl"]
    BLOCK --> AUDIT
```

You can wire `zta` in three ways:

| Mode | Command | Use it when |
|------|---------|-------------|
| **Hook** *(recommended)* | `zta init` | Your agent supports hooks. Claude Code, Codex, Cursor, and Copilot all do. |
| **Sandbox** | `zta run -- <agent>` | Your agent has no hooks. Works with any CLI agent. |
| **Container** | `zta run --backend=docker --image=<img> -- <agent>` | You need real isolation. Requires Docker. |

Container example: `zta run --backend=docker --image=node:20 -- claude`

### Container mode blocks the network by default

Container mode sets `--network none`. This isolates two different things, and
they need different network settings. Choose the one that matches your case.

1. **You run the agent CLI inside the container** (the example above runs
   `claude` there). The agent CLI must reach its model backend, such as
   `api.anthropic.com`, on every turn. With `--network none` the first API call
   fails. Add `--network bridge` so the agent can reach its backend:

   ```bash
   zta run --backend=docker --image=node:20 --network bridge -- claude
   ```

   `--network bridge` opens general outbound network. A hostile or
   prompt-injected agent can then send data to any host. The repository is
   mounted at `/workspace`, so this includes the code you gave the agent. Use
   this mode when you accept that risk for the agent process.

2. **You run only a shell command inside the container**, and the agent CLI runs
   on the host. Keep the default `--network none`. The command cannot reach the
   network at all. This is the strongest containment.

The default stays `none` on purpose. A blocked network fails loud and safe. An
open network fails silent and unsafe. See [Honest limits](#honest-limits).

The container network is your infrastructure choice. `zta` sets a safe default
and passes `--network` straight to Docker. It does not decide your egress
policy for you.

---

## Everyday use

After `zta init`, use your agent as normal. `zta` stays quiet. It speaks only to
block an action, and it tells the agent why, so the agent can adjust.

**Run any agent through the sandbox.** No hook setup is needed:

```bash
zta run -- aider           # or codex, cursor-agent, or even: zta run -- bash
```

**See what was allowed and blocked.** `zta` writes one line for each decision to
`.zta/logs/audit.jsonl` in your project. The log records the command and the
path. It never records file content, because that content may be the secret a
rule is blocking.

```bash
zta log                # follow decisions live
zta log --blocked      # show only blocks. Use --allowed for the reverse
zta log --no-follow    # print recent decisions, then exit
zta log -n 50          # show the last 50 first. Use --json for raw JSONL
```

Each line reads `time · DECISION · action · command/path`. A block also shows
the `[control/rule]` that fired.

For a shell command, the record also holds a `shell` field. This field shows the
commands the shell would really run, after `zta` unwraps forms such as `sh -c`
and `sudo`. It reports nothing to enforce yet. It exists so you can compare a
structural view against the current rules on real traffic. See
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

**Check your setup.** This works well as a CI step:

```bash
zta audit .           # scores your config and fails if the repo is not guarded
```

---

## What is blocked

The defaults cover the common dangers. You need no config.

| Blocks | Examples |
|--------|----------|
| Destructive deletes and remote code | `rm -rf /`, `curl … \| bash` |
| Credential access | reads of `.env`, SSH keys, `.aws/credentials` |
| Secrets in code | commits of API keys, tokens, private keys |
| Tampering | writes to agent hook config, `.zta/`, `.git/`, or the active policy file |
| Web-fetch SSRF | fetches of `169.254.169.254`, `localhost`, private IPs, `file://` URLs |
| MCP tool calls | every call, until you approve a server |

### MCP tool calls

MCP is the one exception to "nothing is blocked out of the box". Server
capabilities vary too much to guess which tools are dangerous. A shell server
and a docs-search server are not the same risk. So `zta` blocks every MCP call
until you name the servers you trust:

```json
{ "allow_mcp": [
  { "name": "github-mcp", "control": "AC-02",
    "reason": "repo issue triage",
    "pattern": "^mcp__github__" }
] }
```

Use `deny_mcp` to remove one tool from a server you otherwise allow. For
example, allow `^mcp__github__` but deny the delete-repo tool.

### Your own rules

Run `zta init --policy` to create and activate `zta.json`. The generated hook
stores a shell-safe token for the absolute project root. A missing or invalid
selected policy blocks instead of falling back to defaults. After you move the
repository, run `zta init --policy` again to refresh the token.

Use `--policy FILE` when you invoke `zta guard` or `zta run` directly. Each rule
is a name and a regular expression.

This example blocks `terraform apply`:

```json
{ "deny_exec": [
  { "name": "no-terraform-apply", "control": "AC-01",
    "reason": "infra changes go through CI",
    "pattern": "(?i)terraform[[:space:]]+apply" }
] }
```

A `deny_exec` rule matches the command text. It also matches the parsed
arguments, so quoting cannot split a rule apart: `sh -c 'terraform'" apply"`
still trips the example above.

`zta` write-protects the policy file that it is running under. The agent cannot
edit the file to loosen its own rules.

Note that a rule set you supply **replaces** that set. A `zta.json` with its own
`deny_exec` removes every built-in exec rule. Structural rules live under
`deny_command`, a separate key, so overriding `deny_exec` does not silently
remove those as well.

### Turn a rule off

Name it. This works for any rule, built-in or your own:

```json
{ "disable_rules": ["destructive-delete-ast"] }
```

### Structural analysis

`zta` parses each shell command and applies rules to the parsed arguments, not
only to the text. That is what lets it block `rm -rf -- /`, which the text rule
misses, and allow `git commit -m 'do not rm -rf / ever'`, which the text rule
wrongly blocks.

A command it can parse but cannot read fully, such as `rm -rf "$T"`, is put to
you as a prompt. Where no one can be asked, the answer is no, never yes. Set
`--ask deny` or `ZTA_ASK_MODE=deny` to skip the prompt and refuse.

The same rule applies to wrapper options. If `zta` does not know whether an
option consumes the next argument, it does not guess where the command starts.
It asks, and it denies when no human can answer.

```json
{ "structural": "shadow" }
```

`enforce` is the default. `shadow` runs the analysis and records what it would
have decided in the audit log, changing nothing, which is how you check the
effect on your own traffic first. `off` skips it. `ZTA_STRUCTURAL` overrides
this setting.

### Confine deletes to the repo

```json
{ "restrict_deletes_to_root": true }
```

Off by default, because `rm -rf /tmp/build-cache` is ordinary in a container and
in CI. With it on, a recursive delete whose target resolves outside the project
root is denied.

### Confine writes to the repo

The rules above are a deny-list. They block named dangerous things and allow
everything else. For file writes, you can invert this and allow only your
project tree:

```json
{ "restrict_writes_to_root": true }
```

`zta` then denies every write that resolves outside the project root. It
canonicalizes each path first, so `../` traversal and symlinks cannot get past
the check. This also closes writes to your global agent config, such as
`~/.claude/settings.json`. The repo-scoped tamper rules never covered that file.

This option is off by default. It is stricter than the rest of the policy, and
it would break repos that write outside the tree on purpose.

`allow_write_outside` holds the exceptions. The defaults are `/tmp`, `/var/tmp`,
and `~/.claude/plans/`. Widen the list for your repo, but keep each pattern
tight. These rules *weaken* the policy, unlike every other rule set. A pattern
such as `.*` turns the restriction off and gives no warning.

Read [Honest limits](#honest-limits) with this section. The check covers writes
the agent declares through a write tool. That is not every write it can make.

---

## Honest limits

`zta` is a strong, predictable guardrail. It is not a sandbox. Be clear about
what it does not do.

- **It matches common command shapes, not every trick.** A determined model can
  reach for an interpreter, such as `perl -e unlink`, or an unusual variant.
- **Sandbox (shim) mode is a guardrail, not a cage.** It runs as you. An agent
  that is actively hostile, or that has been prompt-injected, can step around
  it. Use `--backend=docker` for that threat. The operating system enforces it.
- **Hook mode needs the agent to honor its hooks.** Claude Code, Codex, Cursor,
  and Copilot all do today.
- **Web-fetch gating covers SSRF shapes only.** It blocks metadata endpoints,
  internal addresses, and non-web schemes. It does not block exfiltration to an
  arbitrary public host. No reliable signal exists for that, so Docker mode with
  `--network none` handles it. This works for a shell command run in the
  container. It cannot apply to an agent CLI running in the container, because
  that process needs `--network bridge` to reach its own model backend. See
  [Container mode blocks the network by default](#container-mode-blocks-the-network-by-default).
  `zta` also sees only the tool calls the agent declares. A raw socket opened
  inside a `Bash` command is the shell guard's job.
- **`restrict_writes_to_root` covers declared writes and shell redirects.** A
  redirect such as `echo x > ~/.bashrc` now reaches the same checks a `Write`
  does. Codex `apply_patch` still carries no destination path, so nothing
  reaches the check there. `redteam/cases.json` tracks that as a `GAP` case.
- **Credential rules match a mention, not a read.** They look for credential
  paths anywhere in the command text, so `echo see the .env docs` is blocked
  along with `cat .env`. These rules have no structural twin yet, which is what
  would tell one from the other.
- **A command that can run anything cannot be cleared.** Delete and tamper rules
  are matched against parsed arguments, so `grep -r install .claude/` and
  `cpio -o -F .claude/x` are no longer mistaken for writes. But `mvn`, `npm`,
  `python`, `ssh`, `awk` and `docker` run code `zta` never sees, so a text rule
  that fires on one of those stays fired. That is deliberate: clearing it would
  mean trusting an argument list that says nothing about the real payload.
- **Windows PowerShell gets no structural analysis.** The parser reads POSIX
  shell. On Windows, where an agent may hand `zta` PowerShell, only the text
  rules apply. `redteam/cases.json` tracks three `GAP` cases for it.
- **An unreadable target becomes a question, and a question needs someone to
  ask.** `rm -rf "$T"` cannot be judged either way, so it prompts. Under
  `bypassPermissions`, in CI, or with `--ask deny`, there is nobody to prompt
  and it is refused instead. Codex has no prompt in its hook protocol at all.

In short: `zta` stops the expensive accidents and most bad behavior. For an
agent you do not trust, add Docker mode and good repo hygiene.

---

## Requirements

- **To build:** Go 1.26 or later.
- **To run:** a static binary. It needs no runtime, no cgo, and no shared
  libraries.
- **Platforms:** hook mode runs on Linux, macOS, and Windows. Sandbox mode is
  Unix-only.
- **Dependencies:** the binary links one third-party module, `mvdan.cc/sh/v3`,
  which parses shell commands. `go.mod` and `go.sum` pin it by version and hash.
  Run `go list -deps ./cmd/zta` to see the full list.
- Design notes: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

### bash and PowerShell on Windows

The binary is cross-platform. Hook enforcement fires the same way in both
shells. The difference is in what the rules catch.

| | bash / zsh (Linux, macOS, WSL) | PowerShell (native Windows) |
|---|---|---|
| `zta init` and `zta guard` (hook tier) | ✅ | ✅ |
| `zta run` (sandbox and Docker tier) | ✅ | ❌ Unix-only |
| Secret scanning and `force-push` rules | ✅ | ✅ shell-agnostic |
| Destructive and remote-code rules | ✅ | ⚠️ tuned for POSIX syntax |

The destructive rules assume bash syntax. PowerShell forms such as
`Remove-Item -Recurse -Force` and `iwr … | iex` do not match yet.

**On Windows, run your agent under WSL or Git Bash.** That gives you full
coverage. A native PowerShell session still gets hook enforcement, secret
scanning, and the git and tamper guards. It is the weaker setup.

---

## Development

```bash
go test ./... && go vet ./... && gofmt -l .    # gofmt should print nothing
```

CI runs tests, vet, cross-compile, `zta audit`, and a guard smoke-test on every
pull request.

To prove that everything the policy should block is blocked, see
[`redteam/README.md`](redteam/README.md). It covers every rule, every evasion
shape from the security audit, every adapter, and a live-agent checklist against
a real hook.

To publish binaries, tag a release as `vX.Y.Z`.

v0.1 derives from Anthropic, *Zero Trust for AI Agents* (2026). Control mappings
are advisory.
