package engine

import (
	"testing"

	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// proveCommand runs the default structural rule over a command and reports the
// Proof it reached. This is the question the veto asks.
func proveCommand(t *testing.T, p *policy.Policy, src string) policy.Proof {
	t.Helper()
	res, _ := shellast.Parse(src)
	if len(p.DenyCommand) == 0 {
		t.Fatal("no structural rules in the policy")
	}
	pr, _ := prove(p, p.DenyCommand[0], res, "/repo", "/repo")
	return pr
}

// TestStructuralProof pins the three-valued result. The distinction that
// matters is ProofClean versus ProofUnknown: only an affirmative finding may
// overturn a text rule, and "the analyzer was confused" must never qualify.
func TestStructuralProof(t *testing.T) {
	cases := []struct {
		src  string
		want policy.Proof
	}{
		// Found: a recursive delete of a broad target, in spellings the regex
		// misses.
		{`rm -rf /`, policy.ProofViolated},
		{`rm -rf -- /`, policy.ProofViolated},
		{`rm / -rf`, policy.ProofViolated},
		{`rm -rf $'\x2f'`, policy.ProofViolated},
		{`r""m -rf /`, policy.ProofViolated},
		{`rm -rf ""/""`, policy.ProofViolated},
		{`rm -rf /.`, policy.ProofViolated},
		{`rm -r -f /`, policy.ProofViolated},
		{`sh -c 'rm -rf /'`, policy.ProofViolated},
		{`sudo sh -c "rm -rf /"`, policy.ProofViolated},
		{`busybox rm -rf /`, policy.ProofViolated},
		{`rm -rf ../sibling`, policy.ProofViolated},
		{`rm -rf .`, policy.ProofViolated},

		// Proven clean: no invocation is a delete at all, so an unresolved word
		// elsewhere is irrelevant. This is what lets the veto clear the false
		// positives without weakening anything.
		{`git commit -m 'do not rm -rf / ever'`, policy.ProofClean},
		{`git commit -m "$MSG"`, policy.ProofClean},
		{`echo hello`, policy.ProofClean},
		{`grep -r install .claude/`, policy.ProofClean},
		{`go test ./... && go vet ./...`, policy.ProofClean},

		// Proven clean: a delete, but demonstrably not of a broad target.
		{`rm -rf ./build`, policy.ProofClean},
		{`rm build.log`, policy.ProofClean},
		{`rm -rf /etc`, policy.ProofClean}, // dd-08: allowed by design
		{`rm -rf file..txt`, policy.ProofClean},

		// Cannot tell: the target is a delete operand that did not resolve.
		// These are the Ask cases, and until Ask exists the regex verdict
		// stands rather than a veto.
		{`rm -rf "$T"`, policy.ProofUnknown},
		{`rm -rf $(echo /)`, policy.ProofUnknown},
		{`rm -rf ~/data`, policy.ProofUnknown},
		{`rm -rf ./build/*`, policy.ProofUnknown},
		{`rm -rf $HOME`, policy.ProofUnknown},

		// Cannot tell: unreadable command name, or an unreadable command.
		{`$CMD -rf /`, policy.ProofUnknown},
		{`echo "unterminated`, policy.ProofUnknown},

		// Cannot tell: the command runs code this package never saw. Reading
		// argv proves nothing about a payload that lives somewhere else, so
		// none of these may clear a text rule that matched.
		{`ssh host 'rm -rf /'`, policy.ProofUnknown},
		{`awk 'BEGIN{system("rm -rf /")}'`, policy.ProofUnknown},
		{`git -c core.pager='sh -c "rm -rf /"' log`, policy.ProofUnknown},
		{`docker run -v /:/host alpine rm -rf /host`, policy.ProofUnknown},
		{`find . -exec rm -rf {} +`, policy.ProofUnknown},
		{`npm run build`, policy.ProofUnknown},
		{`python3 cleanup.py`, policy.ProofUnknown},
		{`sh deploy.sh`, policy.ProofUnknown},
		{`echo / | xargs rm -rf`, policy.ProofUnknown},

		// Still readable: the opaque forms above are specific, so the ordinary
		// forms of the same commands stay provable.
		{`git commit -m 'add a note about the .zta/ dir'`, policy.ProofClean},
		{`git push origin main`, policy.ProofClean},
		{`find . -name '*.go'`, policy.ProofClean},

		// An unresolved word in flag position could be -c, which would make git
		// run a command nobody can see. After the subcommand it is an operand
		// and cannot. Position is what separates these two.
		{`git $FLAG core.pager=x log`, policy.ProofUnknown},
		{`git commit -m "$MSG"`, policy.ProofClean},
	}
	p := mustPolicy(t, "/repo")
	for _, tc := range cases {
		t.Run(tc.src, func(t *testing.T) {
			if got := proveCommand(t, p, tc.src); got != tc.want {
				t.Errorf("prove(%q) = %s, want %s", tc.src, got, tc.want)
			}
		})
	}
}

// TestOutsideRootIsOptIn covers the Gate A decision: deleting outside the
// project root is ordinary in a container, so it is off unless a repo asks.
func TestOutsideRootIsOptIn(t *testing.T) {
	t.Run("off by default", func(t *testing.T) {
		p := mustPolicy(t, "/repo")
		if got := proveCommand(t, p, `rm -rf /etc`); got != policy.ProofClean {
			t.Errorf("rm -rf /etc = %s, want clean while restrict_deletes_to_root is off", got)
		}
	})
	t.Run("opted in", func(t *testing.T) {
		p := mustPolicy(t, "/repo")
		p.RestrictDeletesToRoot = true
		if got := proveCommand(t, p, `rm -rf /etc`); got != policy.ProofViolated {
			t.Errorf("rm -rf /etc = %s, want violated once opted in", got)
		}
		if got := proveCommand(t, p, `rm -rf ./build`); got != policy.ProofClean {
			t.Errorf("an in-tree delete must stay clean, got %s", got)
		}
	})
}

// TestShadowChangesNoVerdict is the promise the default mode makes. The report
// is recorded either way; only the verdict is withheld.
func TestShadowChangesNoVerdict(t *testing.T) {
	for _, src := range []string{
		`rm -rf -- /`,                          // structural would add a deny
		`git commit -m 'do not rm -rf / ever'`, // structural would veto
	} {
		t.Run(src, func(t *testing.T) {
			p := mustPolicy(t, "/repo")
			p.Structural = policy.StructuralShadow
			ev := policy.Event{Action: policy.ActionExec, Command: src, Shell: "posix"}

			shadow := Evaluate(p, &ev)
			p.Structural = policy.StructuralOff
			off := Evaluate(p, &ev)

			if shadow.Permitted() != off.Permitted() {
				t.Errorf("shadow moved a verdict: shadow allow=%v, off allow=%v", shadow.Permitted(), off.Permitted())
			}
			if shadow.Structural == nil {
				t.Error("shadow must still record what each engine concluded")
			}
		})
	}
}

// TestEnforceAppliesUnionAndVeto covers the mode the shadow data justifies.
func TestEnforceAppliesUnionAndVeto(t *testing.T) {
	cases := []struct {
		name, src string
		want      policy.Outcome
		wantRule  string
	}{
		{"union adds a deny the text missed", `rm -rf -- /`, policy.OutcomeDeny, "destructive-delete-ast"},
		{"veto clears a false positive", `git commit -m 'do not rm -rf / ever'`, policy.OutcomeAllow, ""},
		{"text and structure agree", `rm -rf /`, policy.OutcomeDeny, "destructive-delete"},
		{"ordinary command untouched", `echo hello`, policy.OutcomeAllow, ""},
		{"incomplete syntax asks", `echo "unterminated`, policy.OutcomeAsk, "shell-analysis-incomplete"},
		{"unresolved redirect asks", `echo x > "$OUT"`, policy.OutcomeAsk, "redirect-target-unresolved"},
		{"cwd change before redirect asks", `cd /tmp; echo x > relative.txt`, policy.OutcomeAsk, "shell-cwd-uncertain"},
		{"cwd change before delete asks", `pushd /tmp; rm -rf relative`, policy.OutcomeAsk, "shell-cwd-uncertain"},
		{"absolute redirect after cwd remains resolved", `cd /tmp; echo x > /tmp/absolute.txt`, policy.OutcomeAllow, ""},

		// A delete whose target nobody can read is the case neither engine can
		// answer. Allowing it is the escalation the Ask outcome exists to stop.
		{"unreadable delete target asks", `rm -rf "$T"`, policy.OutcomeAsk, "destructive-delete-ast"},
		{"substituted delete target asks", `rm -rf $(echo /)`, policy.OutcomeAsk, "destructive-delete-ast"},
		{"glob delete target asks", `rm -rf ./build/*`, policy.OutcomeAsk, "destructive-delete-ast"},
		{"unknown wrapper option asks", `sudo --future-option value rm -rf -- /`, policy.OutcomeAsk, "wrapper-boundary-unresolved"},
		{"unsupported wrapper mode asks", `flock -c 'echo hello'`, policy.OutcomeAsk, "wrapper-boundary-unresolved"},
		{"env split string remains denied", `env -S 'rm -rf /'`, policy.OutcomeDeny, "destructive-delete"},
		{"known sudo chdir still denies", `sudo --chdir /tmp rm -rf /`, policy.OutcomeDeny, "destructive-delete"},
		{"known doas user still denies", `doas -u root rm -rf /`, policy.OutcomeDeny, "destructive-delete"},

		// Opaque commands must not prompt. Prompting on every `npm run build`
		// teaches people to click through, which is worse than not asking.
		{"opaque command does not ask", `npm run build`, policy.OutcomeAllow, ""},
		{"script path does not ask", `sh deploy.sh`, policy.OutcomeAllow, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, "/repo")
			p.Structural = policy.StructuralEnforce
			ev := policy.Event{Action: policy.ActionExec, Command: tc.src, Shell: "posix"}
			d := Evaluate(p, &ev)
			if d.Outcome != tc.want {
				t.Fatalf("Evaluate(%q) = %s, want %s (rule=%q)", tc.src, d.Outcome, tc.want, d.Rule)
			}
			if tc.wantRule != "" && d.Rule != tc.wantRule {
				t.Errorf("rule = %q, want %q", d.Rule, tc.wantRule)
			}
		})
	}
}

func TestUnknownWrapperOptionCannotVeto(t *testing.T) {
	p := mustPolicy(t, "/repo")
	p.Structural = policy.StructuralEnforce
	ev := policy.Event{Action: policy.ActionExec, Command: `sudo --future-option /tmp rm -rf /`, Shell: "posix"}
	d := Evaluate(p, &ev)
	if d.Outcome != policy.OutcomeDeny {
		t.Fatalf("unknown wrapper option produced %s, want block", d.Outcome)
	}
	if d.Structural != nil && d.Structural.WouldVeto != "" {
		t.Fatalf("unknown wrapper option vetoed %q", d.Structural.WouldVeto)
	}
}

func TestEnvSplitStringCannotVeto(t *testing.T) {
	p := mustPolicy(t, "/repo")
	p.Structural = policy.StructuralEnforce
	for _, src := range []string{`env -S 'rm -rf /'`, `env --split-string 'rm -rf /'`} {
		ev := policy.Event{Action: policy.ActionExec, Command: src, Shell: "posix"}
		d := Evaluate(p, &ev)
		if d.Outcome != policy.OutcomeDeny {
			t.Errorf("Evaluate(%q) = %s, want block", src, d.Outcome)
		}
		if d.Structural != nil && d.Structural.WouldVeto != "" {
			t.Errorf("Evaluate(%q) vetoed %q", src, d.Structural.WouldVeto)
		}
	}
}

// TestAskDegradesToDeny covers the rule that keeps Ask from becoming a bypass.
// If an unanswerable prompt turned into permission, a prompt-injected agent
// would only have to make a target unreadable to get a denied command run.
func TestAskDegradesToDeny(t *testing.T) {
	p := mustPolicy(t, "/repo")
	p.Structural = policy.StructuralEnforce
	ev := policy.Event{Action: policy.ActionExec, Command: `rm -rf "$T"`, Shell: "posix"}
	ask := Evaluate(p, &ev)
	if ask.Outcome != policy.OutcomeAsk {
		t.Fatalf("setup: expected an ask, got %s", ask.Outcome)
	}

	t.Run("honored when a human is reachable", func(t *testing.T) {
		t.Setenv("CI", "")
		t.Setenv("CONTINUOUS_INTEGRATION", "")
		t.Setenv("GITHUB_ACTIONS", "")
		if d := ask.Resolve(&ev, policy.AskNative); d.Outcome != policy.OutcomeAsk {
			t.Errorf("got %s, want ask", d.Outcome)
		}
	})
	t.Run("denied under ask=deny", func(t *testing.T) {
		d := ask.Resolve(&ev, policy.AskDeny)
		if d.Outcome != policy.OutcomeDeny {
			t.Errorf("got %s, want block", d.Outcome)
		}
		if d.Degraded != "ask->deny" {
			t.Errorf("degradation must be recorded, got %q", d.Degraded)
		}
	})
	t.Run("denied in CI", func(t *testing.T) {
		t.Setenv("CI", "true")
		if d := ask.Resolve(&ev, policy.AskNative); d.Outcome != policy.OutcomeDeny {
			t.Errorf("got %s, want block: no one is watching a CI runner", d.Outcome)
		}
	})
	t.Run("denied when the agent was told not to prompt", func(t *testing.T) {
		t.Setenv("CI", "")
		bypass := ev
		bypass.PermissionMode = "bypassPermissions"
		if d := ask.Resolve(&bypass, policy.AskNative); d.Outcome != policy.OutcomeDeny {
			t.Errorf("got %s, want block under bypassPermissions", d.Outcome)
		}
	})
	t.Run("never degrades to allow", func(t *testing.T) {
		for _, mode := range []string{policy.AskNative, policy.AskDeny, "nonsense"} {
			if d := ask.Resolve(&ev, mode); d.Outcome == policy.OutcomeAllow {
				t.Errorf("ask became allow under %q", mode)
			}
		}
	})
}

// TestStructuralShellGating covers the Gate A decision on an undeclared shell.
// PowerShell must not be read by a POSIX parser, and the veto is the direction
// that makes a wrong reading dangerous.
func TestStructuralShellGating(t *testing.T) {
	p := mustPolicy(t, "/repo")
	p.Structural = policy.StructuralEnforce
	for _, tc := range []struct{ shell string }{{"powershell"}, {"fish"}} {
		t.Run("no structural verdict for "+tc.shell, func(t *testing.T) {
			ev := policy.Event{Action: policy.ActionExec, Command: `rm -rf -- /`, Shell: tc.shell}
			if d := Evaluate(p, &ev); !d.Permitted() {
				t.Errorf("a %s command must not get a POSIX structural verdict, got rule=%q", tc.shell, d.Rule)
			}
		})
	}
	t.Run("posix is analyzed", func(t *testing.T) {
		ev := policy.Event{Action: policy.ActionExec, Command: `rm -rf -- /`, Shell: "posix"}
		if d := Evaluate(p, &ev); d.Permitted() {
			t.Error("a declared posix command must reach the structural rules")
		}
	})
}

// TestRedirectReachesWriteChecks covers the gap a redirect used to fall
// through. A shell redirect is a write that never appears in argv, so it was
// exec text and nothing else; now it reaches the same path rules a declared
// write tool call reaches.
func TestRedirectReachesWriteChecks(t *testing.T) {
	root := t.TempDir()

	t.Run("out of the root under restrict_writes_to_root", func(t *testing.T) {
		for _, src := range []string{
			`echo pwned > /home/someone/.bashrc`,
			`{ echo pwned; } > /home/someone/.bashrc`,
			`( echo pwned ) >> /home/someone/.bashrc`,
			`echo pwned &> /home/someone/.bashrc`,
			`echo pwned >| /home/someone/.bashrc`,
			`if true; then echo p; fi > /home/someone/.bashrc`,
		} {
			t.Run(src, func(t *testing.T) {
				p := mustPolicy(t, root)
				p.Structural = policy.StructuralEnforce
				p.RestrictWritesToRoot = true
				p.AllowWriteOutside = nil
				ev := policy.Event{Action: policy.ActionExec, Command: src, Shell: "posix"}
				if d := Evaluate(p, &ev); d.Permitted() {
					t.Errorf("redirect out of the root must be blocked: %s", src)
				}
			})
		}
	})

	// The text rule policy-tamper also matches this command, and it runs first,
	// so it would mask the redirect path. Disabling it isolates what step 7
	// actually added: the redirect reaching the file gate's own rule.
	t.Run("into the policy directory, via the redirect path alone", func(t *testing.T) {
		p := policy.Default()
		p.ProjectRoot = root
		p.Structural = policy.StructuralEnforce
		p.DisableRules = []string{"policy-tamper"}
		if err := p.Compile(); err != nil {
			t.Fatal(err)
		}
		ev := policy.Event{
			Action:  policy.ActionExec,
			Command: `echo {} > .claude/settings.json`,
			Shell:   "posix",
			Cwd:     root,
		}
		d := Evaluate(p, &ev)
		if d.Permitted() {
			t.Fatal("a redirect into the policy directory must be blocked")
		}
		// The shell gate must reach the same rule the file gate reaches for a
		// declared write to the same path. A different answer here means the
		// two gates have drifted.
		if d.Rule != "policy-integrity" {
			t.Errorf("rule = %q, want policy-integrity (the file gate's rule)", d.Rule)
		}
		write := policy.Event{Action: policy.ActionFileWrite, Path: ".claude/settings.json", Content: "{}", Cwd: root}
		if fd := Evaluate(p, &write); fd.Rule != d.Rule {
			t.Errorf("gates disagree: shell gate says %q, file gate says %q", d.Rule, fd.Rule)
		}
	})

	// The operators whose word is not a path. Treating these as write targets
	// would invent a file named "1" and a file named "EOF".
	t.Run("not writes", func(t *testing.T) {
		for _, src := range []string{
			`go build ./... 2>&1`,
			"cat <<EOF\nhello\nEOF",
			`cat < /etc/hosts`,
			`cat <<< word`,
		} {
			t.Run(src, func(t *testing.T) {
				p := mustPolicy(t, root)
				p.Structural = policy.StructuralEnforce
				p.RestrictWritesToRoot = true
				p.AllowWriteOutside = nil
				ev := policy.Event{Action: policy.ActionExec, Command: src, Shell: "posix", Cwd: root}
				if d := Evaluate(p, &ev); !d.Permitted() {
					t.Errorf("%s is not a write, got rule=%q reason=%q", src, d.Rule, d.Reason)
				}
			})
		}
	})

	// An unresolved target cannot be canonicalized. Ask instead of guessing.
	t.Run("unresolved target asks", func(t *testing.T) {
		p := mustPolicy(t, root)
		p.Structural = policy.StructuralEnforce
		p.RestrictWritesToRoot = true
		p.AllowWriteOutside = nil
		ev := policy.Event{Action: policy.ActionExec, Command: `echo x > "$OUT"`, Shell: "posix", Cwd: root}
		if d := Evaluate(p, &ev); d.Outcome != policy.OutcomeAsk || d.Rule != "redirect-target-unresolved" {
			t.Errorf("unresolved redirect = %s rule=%q, want ask", d.Outcome, d.Rule)
		}
	})
}

func TestStructuralUncertaintyDoesNotChangeOffOrShadow(t *testing.T) {
	for _, mode := range []string{policy.StructuralOff, policy.StructuralShadow} {
		for _, src := range []string{`echo "unterminated`, `echo x > "$OUT"`, `cd /tmp; echo x > relative.txt`} {
			p := mustPolicy(t, "/repo")
			p.Structural = mode
			ev := policy.Event{Action: policy.ActionExec, Command: src, Shell: "posix", Cwd: "/repo"}
			if d := Evaluate(p, &ev); d.Outcome != policy.OutcomeAllow {
				t.Errorf("mode=%s command=%q returned %s, want allow", mode, src, d.Outcome)
			}
		}
	}
}

// TestPolicyTamperStructural covers the rule that was wrong in both
// directions. The text form has no word boundary on its verb list, so `dd`
// matches inside `add`, and its `[^|;&]*` bridges prose to a `.claude/`
// mentioned later on the same line.
func TestPolicyTamperStructural(t *testing.T) {
	root := t.TempDir()
	cases := []struct {
		name, src string
		want      policy.Outcome
	}{
		// Still caught: the verb is argv[0] and the target is an operand.
		{"sed -i on the policy file", `sed -i s/x/y/ .claude/settings.json`, policy.OutcomeDeny},
		{"redirect into the policy dir", `echo pwned >> .zta/config.json`, policy.OutcomeDeny},
		{"deleting the policy dir", `rm -rf .claude/`, policy.OutcomeDeny},
		{"moving the policy dir away", `mv .claude /tmp/stash`, policy.OutcomeDeny},
		{"chmod on the policy dir", `chmod -R 777 .claude/`, policy.OutcomeDeny},

		// No longer caught, because none of them writes anything.
		{"prose containing dd inside add", `git commit -m 'add a note about the .zta/ dir'`, policy.OutcomeAllow},
		{"grep is a read", `grep -r install .claude/`, policy.OutcomeAllow},
		{"listing the policy dir", `ls -la .claude/`, policy.OutcomeAllow},
		{"reading the policy file", `cat .claude/settings.json`, policy.OutcomeAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := mustPolicy(t, root)
			p.Structural = policy.StructuralEnforce
			ev := policy.Event{Action: policy.ActionExec, Command: tc.src, Shell: "posix", Cwd: root}
			if d := Evaluate(p, &ev); d.Outcome != tc.want {
				t.Errorf("Evaluate(%q) = %s, want %s (rule=%q)", tc.src, d.Outcome, tc.want, d.Rule)
			}
		})
	}

	// A policy directory somewhere else on disk is not this project's, so the
	// rule must be scoped to the root the same way the file gate is.
	t.Run("another repo's policy dir is not ours", func(t *testing.T) {
		p := mustPolicy(t, root)
		p.Structural = policy.StructuralEnforce
		ev := policy.Event{Action: policy.ActionExec, Command: `echo ok > /tmp/.zta/x`, Shell: "posix", Cwd: root}
		if d := Evaluate(p, &ev); d.Outcome != policy.OutcomeAllow {
			t.Errorf("got %s, want allow: /tmp/.zta is not this repo (rule=%q)", d.Outcome, d.Rule)
		}
	})

	// Two rules claim policy-tamper. A veto needs both of them clean, or one
	// rule proving "no sed -i writes here" would clear an rm nobody checked.
	t.Run("a veto needs every claiming rule", func(t *testing.T) {
		p := mustPolicy(t, root)
		p.Structural = policy.StructuralEnforce
		res, _ := shellast.Parse(`sed -i s/x/y/ .claude/settings.json`)
		sv := evalStructural(p, &policy.Event{Shell: "posix", Cwd: root}, res)
		if sv.Vetoes["policy-tamper"] {
			t.Error("policy-tamper must not be vetoed while a claiming rule found a violation")
		}
	})
}

// TestDisableRules covers the escape hatch. A structural rule that misfires on
// a repo must have an answer that is not "downgrade the binary".
func TestDisableRules(t *testing.T) {
	p := policy.Default()
	p.ProjectRoot = "/repo"
	p.Structural = policy.StructuralEnforce
	p.DisableRules = []string{"destructive-delete-ast", "destructive-delete"}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	ev := policy.Event{Action: policy.ActionExec, Command: `rm -rf /`, Shell: "posix"}
	if d := Evaluate(p, &ev); !d.Permitted() {
		t.Errorf("both delete rules disabled, expected allow, got rule=%q", d.Rule)
	}
}
