package shellast

import (
	"fmt"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

// fuzzLimits keep one iteration cheap while still exercising every cap. The
// nesting cap is lower than the default so the fuzzer reaches it often.
var fuzzLimits = Limits{MaxInputBytes: 4 << 10, MaxDepth: 8, MaxInvocations: 256, MaxNesting: 200}

// fuzzSeeds are structurally diverse rather than numerous. Each one reaches a
// different branch: a node kind, a redirect operator, a wrapper grammar, a
// quoting form, or a cap. The value of a seed is the shape it teaches the
// fuzzer to mutate, so near-duplicate spellings of one shape add nothing.
var fuzzSeeds = []string{
	// simple commands and separators
	`echo hello`,
	`a && b || c`,
	`a; b & c`,
	`a | b | c`,
	// every compound node kind, each carrying a redirect
	`{ echo x; } > /root/f`,
	`( echo x ) > /root/f`,
	`if true; then echo x; fi > /root/f`,
	`while false; do echo x; done > /root/f`,
	`for i in a b; do echo $i; done > /root/f`,
	`case x in x) echo y;; esac > /root/f`,
	`f() { rm -rf /; }`,
	`time echo x`,
	`coproc echo x`,
	// redirect operators, both the paths and the non-paths
	`echo x >> f`,
	`echo x >| f`,
	`echo x &> f`,
	`echo x &>> f`,
	`echo x <> f`,
	`echo x 2>&1`,
	"cat <<EOF\nbody\nEOF",
	"cat <<-TAB\nbody\nTAB",
	`cat <<< word`,
	`cat < f`,
	// interpreters and wrappers
	`sh -c 'rm -rf /'`,
	`sudo sh -c "rm -rf /"`,
	`busybox rm -rf /`,
	`busybox sh -c 'rm -rf /'`,
	`timeout 5 rm -rf /`,
	`flock -w 5 /tmp/lock rm -rf /`,
	`env FOO=bar rm -rf /`,
	`sudo --chdir /tmp rm -rf /`,
	`sudo --future-option value rm -rf -- /`,
	`flock -c 'rm -rf /'`,
	`echo / | xargs rm -rf`,
	// expansion and quoting forms, all of which must poison
	`rm -rf $HOME`,
	`rm -rf "${HOME}"`,
	`rm -rf $(echo /)`,
	"rm -rf `echo /`",
	`rm -rf $'\x2f'`,
	`rm -rf ~/data`,
	`rm -rf ./build/*`,
	`rm -rf ?(a|b)`,
	`echo $((1 + 2))`,
	`diff <(a) <(b)`,
	`rm -rf ""/""`,
	`r""m -rf /`,
	`rm -rf -- /`,
	// caps and edge shapes
	``,
	`   `,
	`$(($(($((1))))))`,
	"\x00",
	`echo "unterminated`,
}

// FuzzParse asserts the invariants the package's safety rests on. Each one is
// a property a policy rule will rely on, so a counterexample is a bug in the
// analyzer rather than a surprising input.
func FuzzParse(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, src string) {
		res, err := ParseWithLimits(src, fuzzLimits)

		// Every outcome carries a Result, so a caller that logs never has to
		// reconstruct one. A nil Result would read downstream as "no commands
		// here", which is a silent allow.
		if res == nil {
			t.Fatalf("nil Result (err=%v)", err)
		}
		if err != nil {
			if res.ParseError == "" {
				t.Fatalf("error %v not recorded on the Result", err)
			}
			if res.Complete() {
				t.Fatal("a failed parse must not report Complete")
			}
			return
		}
		if res.ParseError != "" {
			t.Fatalf("ParseError %q set with no error returned", res.ParseError)
		}

		if n := len(res.Invocations); n > fuzzLimits.MaxInvocations {
			t.Fatalf("emitted %d invocations, cap is %d", n, fuzzLimits.MaxInvocations)
		}
		if res.Truncated && res.TruncReason == "" {
			t.Fatal("Truncated with no reason: an operator cannot act on this")
		}

		for i, in := range res.Invocations {
			// An entry with neither argv nor a redirect describes nothing, and
			// an empty description reads downstream as "nothing to check".
			if len(in.Argv) == 0 && len(in.Redirects) == 0 {
				t.Fatalf("invocation %d (origin %q) carries no information", i, in.Origin)
			}
			for j, a := range in.Argv {
				checkArg(t, a, "invocation %d argv %d", i, j)
			}
			for j, rd := range in.Redirects {
				checkArg(t, rd.Target, "invocation %d redirect %d (%s)", i, j, rd.Op)
				if rd.Op == "" {
					t.Fatalf("invocation %d redirect %d has no operator", i, j)
				}
			}
			// Resolution() is what a rule calls before trusting Raw, so it must
			// never report Resolved over an argv that is not.
			if in.Resolution() == Resolved {
				if len(in.Argv) == 0 {
					t.Fatalf("invocation %d reports Resolved with no argv", i)
				}
				for j, a := range in.Argv {
					if a.Resolution != Resolved {
						t.Fatalf("invocation %d reports Resolved over unresolved argv %d", i, j)
					}
				}
			}
		}

		// The sweeps are the mechanism that keeps a closed type switch over a
		// third-party AST from silently dropping work. Assert the invariant
		// rather than trusting the switch to stay complete. A truncated walk
		// stopped early by design, so it is exempt.
		if res.Truncated {
			return
		}
		file, perr := parseFile(src)
		if perr != nil {
			return
		}
		w := walkFile(file, fuzzLimits)
		if w.res.Truncated {
			return
		}
		var missedCalls, missedRedirs int
		syntax.Walk(file, func(node syntax.Node) bool {
			switch n := node.(type) {
			case *syntax.CallExpr:
				if len(n.Args) > 0 && !w.seen[n] {
					missedCalls++
				}
			case *syntax.Redirect:
				if n.Word != nil && !w.seenRedir[n] {
					missedRedirs++
				}
			}
			return true
		})
		if missedCalls > 0 {
			t.Fatalf("sweep missed %d CallExpr node(s): %s", missedCalls, Describe(w.res))
		}
		if missedRedirs > 0 {
			t.Fatalf("sweepRedirects missed %d Redirect node(s): %s", missedRedirs, Describe(w.res))
		}
	})
}

// checkArg asserts the poison-never-drop property: an unresolved value must
// carry no literal a caller could mistake for a proven one, and must say why
// it is unresolved so the operator message means something.
func checkArg(t *testing.T, a Arg, format string, args ...any) {
	t.Helper()
	if a.Resolution == Resolved {
		return
	}
	where := fmt.Sprintf(format, args...)
	if a.Raw != "" {
		t.Fatalf("%s: unresolved but leaked the value %q", where, a.Raw)
	}
	if a.Reason == "" {
		t.Fatalf("%s: unresolved with no reason", where)
	}
}
