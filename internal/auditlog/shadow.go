package auditlog

import (
	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// maxShadow caps how much normalized detail one record carries, for the same
// reason maxCommand exists: keep a line small enough that the append stays
// atomic.
const (
	maxShadow      = 8
	maxShadowChars = 200
)

// ShellShadow is the structural view of a shell command, recorded alongside the
// decision the regex rules produced.
//
// It changes no verdict. It exists so the two views can be compared on real
// traffic before anything depends on the structural one. The fields that matter
// for that comparison are Unresolved and ParseError: they are where a
// structural engine would have to ask instead of answering, and their rate
// decides whether it can be turned on.
type ShellShadow struct {
	// Invocations is each command the shell would actually run, after
	// unwrapping sh -c, sudo, and command substitution.
	Invocations []string `json:"invocations,omitempty"`
	// Unresolved lists why a word could not be proven, e.g. param-expansion.
	Unresolved []string `json:"unresolved,omitempty"`
	// ParseError is set when the command did not parse at all. A structural
	// engine has to fail closed on this, so its rate is a availability signal.
	ParseError string `json:"parse_error,omitempty"`
	// Truncated is set when a resource cap stopped the walk, meaning the
	// invocation list is incomplete.
	Truncated string `json:"truncated,omitempty"`

	// RegexRules, StructuralRules and WouldVeto record what each engine
	// concluded. Recording only the rule that won can measure denials the
	// structural rules added, but never the ones they would remove, and the
	// removals are the direction that needs review before enforcing.
	RegexRules      []string `json:"regex_rules,omitempty"`
	StructuralRules []string `json:"structural_rules,omitempty"`
	ArgvRules       []string `json:"argv_rules,omitempty"`
	WouldVeto       string   `json:"would_veto,omitempty"`
}

// shellShadow renders the engine's structural analysis for the audit log.
//
// It does not parse. The analysis is the one the engine reached its verdict
// with, handed over on the Decision, so the record describes the reasoning that
// actually happened rather than a second pass run afterwards. Returns nil when
// there is nothing to describe, so non-exec records stay unchanged.
func shellShadow(res *shellast.Result, rep *policy.StructuralReport) *ShellShadow {
	if res == nil {
		return nil
	}
	if res.ParseError != "" {
		sh := &ShellShadow{ParseError: truncateTo(res.ParseError, maxShadowChars)}
		applyReport(sh, rep)
		return sh
	}
	sh := &ShellShadow{}
	defer applyReport(sh, rep)
	if res.Truncated {
		sh.Truncated = res.TruncReason
	}
	seenReason := map[string]bool{}
	for _, in := range res.Invocations {
		if len(sh.Invocations) < maxShadow {
			sh.Invocations = append(sh.Invocations, truncateTo(in.String(), maxShadowChars))
		}
		for _, a := range in.Argv {
			if a.Resolution == shellast.Resolved || a.Reason == "" {
				continue
			}
			if !seenReason[a.Reason] {
				seenReason[a.Reason] = true
				sh.Unresolved = append(sh.Unresolved, a.Reason)
			}
		}
	}
	return sh
}

// applyReport copies both engines' opinions onto the record.
func applyReport(sh *ShellShadow, rep *policy.StructuralReport) {
	if rep == nil {
		return
	}
	sh.RegexRules = rep.RegexRules
	sh.StructuralRules = rep.StructuralRules
	sh.ArgvRules = rep.ArgvRules
	sh.WouldVeto = rep.WouldVeto
}

func truncateTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
