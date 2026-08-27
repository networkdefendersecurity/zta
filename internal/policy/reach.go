package policy

import "os"

// AskMode selects whether an Ask can be honored at all.
const (
	AskNative = "native" // put the question to the agent's permission prompt
	AskDeny   = "deny"   // no human is reachable; refuse instead of asking
)

// Reachable reports whether a human can answer a prompt for this event.
//
// Ask degrades to Deny wherever the answer is no, and never to Allow. An Ask
// that became an Allow would hand a prompt-injected agent a trivial escalation:
// make the target unreadable and the deny turns into permission. `rm -rf /` is
// denied, and `T=/; rm -rf "$T"` would run.
//
// TTY detection is deliberately not used. A hook never has a terminal, so it
// would report "no human" every time and Ask would never work at all.
func Reachable(e *Event, askMode string) bool {
	if askMode != AskNative {
		return false
	}
	// The agent was told to stop asking, so nothing will be asked.
	if e != nil && e.PermissionMode == "bypassPermissions" {
		return false
	}
	// A CI runner has nobody watching. Any of these being set is enough.
	for _, k := range []string{"CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS"} {
		if os.Getenv(k) != "" {
			return false
		}
	}
	return true
}

// Resolve turns an Ask into the verdict this environment can actually deliver,
// recording the downgrade so the log can tell a policy denial from a question
// nobody was there to answer.
func (d Decision) Resolve(e *Event, askMode string) Decision {
	if d.Outcome != OutcomeAsk || Reachable(e, askMode) {
		return d
	}
	d.Outcome = OutcomeDeny
	d.Degraded = "ask->deny"
	d.Reason += " (no human reachable to ask)"
	return d
}
