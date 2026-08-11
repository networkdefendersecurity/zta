package auditlog

import (
	"strings"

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
}

// shellShadow normalizes a shell command for the audit log. It returns nil for
// an empty command so non-exec records stay unchanged.
func shellShadow(command string) *ShellShadow {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	res, err := shellast.Parse(command)
	if err != nil {
		return &ShellShadow{ParseError: truncateTo(err.Error(), maxShadowChars)}
	}
	sh := &ShellShadow{}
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

func truncateTo(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
