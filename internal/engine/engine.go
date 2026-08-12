// Package engine evaluates a normalized policy.Event against a policy.Policy and
// returns a verdict. It is pure and agent-agnostic: all agent-specific parsing
// happens in adapters before this point. Default verdict is allow; rules block.
//
// Path canonicalization and the path checks live in internal/pathgate, because
// the shell gate needs the same answers for a redirect target as the file gate
// needs for a declared write. Two copies of that logic is how a bypass moves
// next door instead of closing.
package engine

import (
	"github.com/networkdefendersecurity/zta/internal/pathgate"
	"github.com/networkdefendersecurity/zta/internal/policy"
	"github.com/networkdefendersecurity/zta/internal/shellast"
)

// Evaluate returns the policy decision for an event. The order mirrors the
// original guard set: command rules for exec, then file rules for read/write.
func Evaluate(p *policy.Policy, e *policy.Event) policy.Decision {
	switch e.Action {
	case policy.ActionExec:
		return evalExec(p, e)

	case policy.ActionFileRead, policy.ActionFileWrite:
		// Every path rule matches the canonicalized destination, so ../
		// traversal and symlink indirection cannot hide it (audit finding F9).
		// pathgate resolves internally, so a caller cannot skip that step.
		if e.Action == policy.ActionFileWrite {
			if d, blocked := pathgate.CheckWrite(p, e.Path, e.Cwd, p.ProjectRoot); blocked {
				return d
			}
			if d, blocked := matchSet(p.SecretContent, e.Content); blocked {
				return d
			}
		} else if d, blocked := pathgate.CheckRead(p, e.Path, e.Cwd, p.ProjectRoot); blocked {
			return d
		}

	case policy.ActionNetwork:
		if d, blocked := matchSet(p.DenyNetwork, e.URL); blocked {
			return d
		}

	case policy.ActionMCP:
		if d, blocked := matchSet(p.DenyMCP, e.Tool); blocked {
			return d
		}
		if d, blocked := mcpNotAllowed(p, e.Tool); blocked {
			return d
		}
	}
	return policy.Decision{Outcome: policy.OutcomeAllow}
}

// evalExec decides an exec event and attaches the structural analysis it saw.
//
// The command is parsed exactly once per event, here. The audit log reads the
// analysis off the Decision rather than parsing again, so the record describes
// the reasoning that produced the verdict. Two independent parses can differ
// as soon as their limits or inputs diverge, and the log would then describe an
// analysis that never happened.
//
// A parse error never denies on its own. The text rules still decide in that
// case, so failing closed here would refuse commands over a disagreement
// between this parser and the real shell while buying no enforcement.
func evalExec(p *policy.Policy, e *policy.Event) policy.Decision {
	// The error is deliberately not propagated. Parse records it on the Result
	// as ParseError, and the regex rules are the ones enforcing, so a parser
	// disagreement must not deny by itself. prove() gates on Result.Complete
	// instead, which is what keeps a failed parse from vetoing anything.
	res, _ := shellast.Parse(e.Command)

	regexHit, blocked := matchSet(p.DenyExec, e.Command)
	d := policy.Decision{Outcome: policy.OutcomeAllow}
	if blocked {
		d = regexHit
	}
	d.Shell = res

	mode := p.StructuralMode()
	if mode == policy.StructuralOff {
		return d
	}
	sv := evalStructural(p, e, res)
	rep := structuralReport(regexHit, blocked, sv)
	d.Structural = rep
	if mode != policy.StructuralEnforce {
		// Shadow: the report is recorded, the verdict is the regex verdict.
		return d
	}

	// Enforce. A veto only lands on the rule that was proven clean, and only
	// when that rule is the one currently blocking.
	if blocked && sv.Vetoes[regexHit.Rule] {
		d = policy.Decision{Outcome: policy.OutcomeAllow}
		blocked = false
	}
	if !blocked {
		switch {
		// A structural violation denies whether or not the text matched.
		case len(sv.Violated) > 0:
			r := sv.Violated[0]
			d = policy.Decision{Outcome: policy.OutcomeDeny, Rule: r.Name, Control: r.Control, Reason: r.Reason}
		// A text rule the parsed argv matches although the raw text does not,
		// which is a user rule defeated by quoting.
		case sv.ArgvHit != nil:
			d = policy.Block(sv.ArgvHit)
		// A write redirect reaches the same path rules a declared write does.
		// It is never vetoed: the target is a resolved path, and the file
		// gate's answer about it is as good here as it is there.
		case sv.Redirect != nil:
			d = *sv.Redirect
		// A rule guards this command and could not read the position it
		// guards. Neither engine can answer, so a human does. This is what
		// `rm -rf "$T"` reaches, and it is the only path to Ask.
		case len(sv.Ask) > 0:
			r := sv.Ask[0]
			d = policy.Decision{
				Outcome: policy.OutcomeAsk,
				Rule:    r.Name,
				Control: r.Control,
				Reason:  r.Reason + " (target unreadable: " + sv.AskWhy + ")",
			}
		}
	}
	d.Shell = res
	d.Structural = rep
	return d
}

// structuralReport records what each engine concluded, for the audit log.
//
// Both opinions are recorded, not only the winning one. A record of the winner
// alone can measure denials the structural rules added, but never the ones they
// would remove and never the cases where the two agreed, and those are what
// decide whether enforcing is safe.
func structuralReport(regexHit policy.Decision, blocked bool, sv structuralVerdict) *policy.StructuralReport {
	rep := &policy.StructuralReport{}
	if blocked {
		rep.RegexRules = []string{regexHit.Rule}
	}
	for _, r := range sv.Violated {
		rep.StructuralRules = append(rep.StructuralRules, r.Name)
	}
	if blocked && sv.Vetoes[regexHit.Rule] {
		rep.WouldVeto = regexHit.Rule
	}
	// Only worth recording when the raw text missed it; otherwise it is the
	// same finding the regex already reported.
	if sv.ArgvHit != nil && !blocked {
		rep.ArgvRules = []string{sv.ArgvHit.Name}
	}
	if rep.RegexRules == nil && rep.StructuralRules == nil && rep.ArgvRules == nil && rep.WouldVeto == "" {
		return nil // nothing to say; keep the log line small
	}
	return rep
}

// matchSet returns a blocking decision for the first rule that matches s.
func matchSet(rules []*policy.Rule, s string) (policy.Decision, bool) {
	if r := policy.MatchAny(rules, s); r != nil {
		return policy.Block(r), true
	}
	return policy.Decision{}, false
}

// mcpNotAllowed blocks MCP tool calls that are not explicitly allow-listed.
// Unlike every other action, mcp is default-closed: MCP server capabilities
// vary too widely for a fixed block-list to be safe, so the engine requires
// each tool to be named in AllowMCP before it runs (control AC-02, least
// privilege). An empty or unset Tool never matches (MatchAny), so it is
// blocked too — there is nothing to allow-list against.
func mcpNotAllowed(p *policy.Policy, tool string) (policy.Decision, bool) {
	if policy.MatchAny(p.AllowMCP, tool) != nil {
		return policy.Decision{}, false
	}
	return policy.Decision{
		Outcome: policy.OutcomeDeny,
		Rule:    "mcp-not-allow-listed",
		Control: "AC-02",
		Reason:  "MCP tool not in the allow-list: " + tool,
	}, true
}
