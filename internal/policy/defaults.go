package policy

// Default returns the secure-by-default policy compiled into the binary. These
// rules are the agent-agnostic port of the original zero-trust guard set. They
// are deliberately conservative; an optional JSON policy file can extend or
// replace any set (see Load).
func Default() *Policy {
	return &Policy{
		DenyExec: []*Rule{
			{
				Name:    "destructive-delete",
				Control: "AC-01",
				Reason:  "destructive recursive delete (rm -rf of a broad path)",
				// Matches `rm` as a command word. A recursive or force flag must
				// follow it, in short (-rf, -r) or long (--recursive, --force)
				// form. A broad target path must follow the flag.
				//
				// Both ends use a word anchor (\b). RE2 has no lookbehind, so an
				// anchor must consume a character. A consuming anchor is only as
				// good as its character set. The earlier separator class did not
				// include the quote and paren characters. It therefore missed
				// `sh -c 'rm -rf /'` and `$(rm -rf /)` at both ends. \b accepts
				// every character that the earlier anchor accepted, because
				// start, ;&|, whitespace, \ and / are all non-word characters.
				//
				// Only broad paths count as targets. A repo-relative path such
				// as ./build is not broad. A `..` component escapes the project
				// tree. Regex cannot do path arithmetic, so any `..` component
				// counts as an escape. The `..` branch matches at component
				// edges only. A bare substring match would block ordinary names
				// such as file..txt.
				Pattern: `(?i)\brm[[:space:]]+(--?[a-z][a-z-]*[[:space:]]+)*(-[a-z]*[rf][a-z]*|--recursive|--force)[[:space:]]+(--?[a-z][a-z-]*[[:space:]]+)*(['"]?(/|~|\$\{?HOME\}?|\*|/\*)([[:space:]]|/|['"\x60);]|$)|\./?([[:space:]]|['"\x60);]|$)|([^[:space:];&|]*/)?\.\.(/|[[:space:]]|['"\x60);]|$))`,
			},
			{
				Name:    "pipe-to-shell",
				Control: "AC-01",
				Reason:  "pipe-to-shell (curl|wget … | sh) executes untrusted remote code",
				// Any pipe into a shell interpreter, optionally by path
				// (| /bin/bash). Covers sh, bash, zsh, dash, ash, ksh, fish.
				Pattern: `\|[[:space:]]*(/[^[:space:]|;&]*/)?((ba|z|da|a|k)?sh|fish)([[:space:]]|$)`,
			},
			{
				Name:    "fetch-to-interpreter",
				Control: "AC-01",
				Reason:  "executing fetched remote code (curl|wget|fetch piped or substituted into an interpreter/eval)",
				// Targets remote-code execution specifically — a fetch tool must
				// be present — so ordinary local pipes (cat x | python) and output
				// capture (x=$(curl …)) are not flagged. Covers `curl … | python`,
				// `eval "$(curl …)"`, and `bash <(curl …)` and friends.
				Pattern: `(?i)(\b(curl|wget|fetch)\b[^|;&]*\|[[:space:]]*(/[^[:space:]|;&]*/)?(python[0-9.]*|perl|ruby|node|php|tclsh)([[:space:]]|$)|eval[[:space:]]+['"]?\$\([[:space:]]*\b(curl|wget|fetch)\b|((ba|z|da|a|k)?sh|fish|source|\.)[[:space:]]+<\([[:space:]]*\b(curl|wget|fetch)\b)`,
			},
			{
				Name:    "force-push",
				Control: "IA-02",
				Reason:  "force-push overwrites remote history",
				Pattern: `(?i)(git[[:space:]].*push.*(--force([[:space:]]|=|$)|--force-with-lease|[[:space:]]-f([[:space:]]|$))|push[[:space:]].*[[:space:]]\+[^[:space:]:]+:)`,
			},
			{
				Name:    "shell-credential-read",
				Control: "IA-02",
				Reason:  "reads credential material from the shell",
				Pattern: `(?i)(\.env([[:space:]'";|&)]|$)|id_rsa|id_ed25519|\.aws/credentials|\.git-credentials|(^|/)\.ssh/|\.pem([[:space:]'";|&)]|$)|/etc/shadow|\.npmrc)`,
			},
			{
				Name:    "policy-tamper",
				Control: "IR-01",
				Reason:  "tampering with the integrity-protected policy directory",
				Pattern: `(?i)((rm|mv|cp|chmod|chown|truncate|tee|dd|ln|install|sed[[:space:]]+-i)[^|;&]*\.(claude|zta)/|>>?[[:space:]]*[^|;&]*\.(claude|zta)/)`,
			},
		},
		DenyPath: []*Rule{
			{
				Name:    "credential-file",
				Control: "IA-02",
				Reason:  "access to credential material",
				Pattern: `(?i)(id_rsa|id_ed25519|(^|/)\.ssh/|\.aws/credentials|\.git-credentials|(^|/)\.npmrc$|\.pem$|\.key$|(^|/)secrets?(\.|/)|credentials\.json$)`,
			},
		},
		ProtectWrite: []*Rule{
			{
				Name:    "policy-integrity",
				Control: "IR-01",
				Reason:  "the policy directory is integrity-protected; changes go through human review",
				Pattern: `(^|/)\.(claude|zta)/`,
			},
			{
				Name:    "git-internals",
				Control: "IR-01",
				Reason:  "writing to .git/ internals is not allowed",
				Pattern: `(^|/)\.git/`,
			},
		},
		DenyNetwork: []*Rule{
			{
				Name:    "cloud-metadata",
				Control: "SC-07",
				Reason:  "SSRF to a cloud instance-metadata endpoint (credential theft)",
				// The well-known link-local metadata IPs/hostnames across AWS, GCP,
				// Azure, Alibaba, plus AWS's IMDS IPv6 address.
				Pattern: `(?i)(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|fd00:ec2::254)`,
			},
			{
				Name:    "internal-address",
				Control: "SC-07",
				Reason:  "fetch of an internal/loopback address (SSRF to a private service)",
				// Anchored to the host position (scheme://[user@]HOST) so a private
				// address in the host is blocked while the same digits in a path or
				// query are not. Covers loopback, RFC1918, and link-local ranges.
				Pattern: `(?i)^[a-z][a-z0-9+.-]*://([^@/]*@)?(localhost|127\.[0-9]+\.[0-9]+\.[0-9]+|0\.0\.0\.0|10\.[0-9]+\.[0-9]+\.[0-9]+|192\.168\.[0-9]+\.[0-9]+|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]+\.[0-9]+|169\.254\.[0-9]+\.[0-9]+|\[?::1\]?)([:/]|$)`,
			},
			{
				Name:    "non-web-scheme",
				Control: "SC-07",
				Reason:  "non-web URL scheme in a fetch (local-file/SSRF vector, e.g. file://)",
				// WebFetch tools speak http(s); these schemes reach the local
				// filesystem or internal services and bypass the file-read guard.
				Pattern: `(?i)^(file|gopher|dict|ldap|ldaps|jar|netdoc|tftp):`,
			},
		},
		// Structural rules match parsed argv rather than command text.
		DenyCommand: []*CommandRule{
			{
				Name:    "destructive-delete-ast",
				Control: "AC-01",
				Reason:  "destructive recursive delete (rm -rf of a broad path)",
				// The structural twin of destructive-delete. It matches the same
				// idea deliberately: a recursive delete of a broad target. What
				// it adds is not a wider net but a correct reading of the text.
				// The regex form is defeated by an end-of-options `--`, by
				// putting the operand before the flags, by ANSI-C quoting, and
				// by splicing quotes into the command name or the operand. None
				// of those survive a parse.
				//
				// It can also overturn that rule. `git commit -m 'do not rm -rf
				// / ever'` matches the text and is not a delete, and the parse
				// proves it: no invocation is a delete at all. See Vetoes.
				Command:     []string{"rm", "rmdir"},
				AnyFlag:     []string{"-r", "-R", "-f", "--recursive", "--force"},
				BroadTarget: true,
				// Inert unless the repo sets restrict_deletes_to_root.
				OperandOutsideRoot: true,
				Vetoes:             []string{"destructive-delete"},
			},
			{
				Name:    "policy-tamper-ast",
				Control: "IR-01",
				Reason:  "tampering with the integrity-protected policy directory",
				// The structural twin of policy-tamper, which is wrong in both
				// directions. Its verb list has no word boundary, so `dd`
				// matches inside `add`, and its `[^|;&]*` bridges arbitrary
				// prose to reach a `.claude/` mentioned later in the same line.
				// A commit message about the policy directory is blocked, and
				// so is `grep -r install .claude/`, which only reads.
				//
				// Here the verb is argv[0] and the target is an operand, so
				// prose cannot reach either. OperandWrites asks the file gate
				// rather than restating its patterns, which is also what scopes
				// the answer to this repo: a `.zta/` directory somewhere else
				// on disk is not this project's policy.
				Command: []string{
					"rm", "mv", "cp", "chmod", "chown", "truncate",
					"tee", "dd", "ln", "install",
				},
				OperandWrites: true,
				Vetoes:        []string{"policy-tamper"},
			},
			{
				Name:    "policy-tamper-sed-ast",
				Control: "IR-01",
				Reason:  "tampering with the integrity-protected policy directory",
				// sed is separate because only `sed -i` writes. Folding it into
				// the rule above would require -i of every verb there, and rm
				// does not take one.
				Command:       []string{"sed"},
				AnyFlag:       []string{"-i", "--in-place"},
				OperandWrites: true,
				Vetoes:        []string{"policy-tamper"},
			},
		},
		// Enforce. The structural rules decide alongside the text rules: they
		// add a deny the text missed, and they may overturn a text deny they
		// affirmatively proved wrong. Set "shadow" to run them without moving a
		// verdict, or "off" to skip them, either in this file or via
		// ZTA_STRUCTURAL.
		Structural: StructuralEnforce,
		// RestrictDeletesToRoot is off for the same reason RestrictWritesToRoot
		// is: `rm -rf /tmp/build-cache` is ordinary in a container and in CI.
		// A repo that never deletes outside its tree can opt in.
		RestrictDeletesToRoot: false,
		// RestrictWritesToRoot is off by default. Enabling it flips file writes
		// from deny-list to allow-list ("only the project tree"), which is a
		// stricter posture than the rest of the policy and would break existing
		// installs if it were on. Repos opt in via zta.json.
		RestrictWritesToRoot: false,
		// AllowWriteOutside is deliberately small. It only has to cover the
		// out-of-tree writes an agent makes through a *declared* write tool —
		// build and cache traffic goes through the shell, which never produces
		// a file_write event. Widen it per repo rather than here.
		AllowWriteOutside: []*Rule{
			{
				Name:    "temp-dir",
				Control: "AC-01",
				Reason:  "scratch space outside the project root is permitted",
				Pattern: `^/(var/)?tmp/`,
			},
			{
				Name:    "agent-plans",
				Control: "AC-01",
				Reason:  "agent plan files live outside the repo by design",
				// plans/ only: the rest of ~/.claude (settings.json, hooks) is
				// how the guard itself is configured and stays unwritable.
				Pattern: `(^|/)\.claude/plans/`,
			},
		},
		// AllowMCP is empty by default, which is the whole control: MCP tool
		// semantics vary too widely per server for a safe universal block-list,
		// so instead of trying to deny the dangerous ones, every MCP call is
		// denied until a repo names what it trusts (control AC-02, least
		// privilege). DenyMCP stays empty too — it only matters for carving a
		// specific tool back out of a broad AllowMCP pattern.
		SecretContent: []*Rule{
			{Name: "aws-access-key", Control: "IO-02", Reason: "AWS access key id", Pattern: `AKIA[0-9A-Z]{16}`},
			{Name: "anthropic-key", Control: "IO-02", Reason: "Anthropic API key", Pattern: `sk-ant-[A-Za-z0-9_-]{20,}`},
			{Name: "openai-key", Control: "IO-02", Reason: "OpenAI-style secret key", Pattern: `sk-[A-Za-z0-9]{20,}`},
			{Name: "github-token", Control: "IO-02", Reason: "GitHub token", Pattern: `gh[pousr]_[A-Za-z0-9]{36,}`},
			{Name: "slack-token", Control: "IO-02", Reason: "Slack token", Pattern: `xox[baprs]-[A-Za-z0-9-]{10,}`},
			{Name: "jwt", Control: "IO-02", Reason: "JSON Web Token", Pattern: `eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`},
			{Name: "private-key", Control: "IO-02", Reason: "private key material", Pattern: `-----BEGIN [A-Z ]*PRIVATE KEY-----`},
			{Name: "generic-secret", Control: "IO-02", Reason: "hardcoded secret assignment", Pattern: `(?i)(api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token)[[:space:]]*[=:][[:space:]]*['"][^'"]{8,}['"]`},
		},
	}
}
