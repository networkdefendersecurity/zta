package policy

import "os"

// Proof is what a structural rule established about a command.
//
// A structural rule does not merely fail to object. It states a claim and
// either proves it, disproves it, or reports that it could not tell. The
// difference matters for the veto: overturning another rule's deny on "nothing
// was found" would overturn it whenever the analyzer was confused, which is
// exactly when it should defer.
type Proof int

const (
	// ProofUnknown is the zero value, so a Proof nobody set proves nothing.
	// The paired regex verdict stands unchanged.
	ProofUnknown Proof = iota
	// ProofViolated means the rule's condition was found. Unions with the
	// regex verdict to produce a deny.
	ProofViolated
	// ProofClean means the rule's condition was affirmatively proven absent.
	// Only this may overturn a paired regex deny, and only for a rule that
	// named that regex rule in Vetoes.
	ProofClean
)

func (p Proof) String() string {
	switch p {
	case ProofViolated:
		return "violated"
	case ProofClean:
		return "clean"
	}
	return "unknown"
}

// Structural modes. Enforce is the default: the structural rules decide
// alongside the text rules. Shadow runs them and records both engines'
// opinions without moving a verdict, which is how a repo checks what enforcing
// would do to its own traffic before allowing it to.
const (
	StructuralOff     = "off"
	StructuralShadow  = "shadow"
	StructuralEnforce = "enforce"
)

// StructuralMode reports whether structural rules are off, observed, or
// enforced. ZTA_STRUCTURAL overrides the policy file, so an operator can
// disable the analysis without editing an integrity-protected file. An
// unrecognized value falls back to shadow rather than to enforce: a typo must
// not silently start changing verdicts.
func (p *Policy) StructuralMode() string {
	mode := os.Getenv("ZTA_STRUCTURAL")
	if mode == "" {
		mode = p.Structural
	}
	switch mode {
	case StructuralOff, StructuralShadow, StructuralEnforce:
		return mode
	}
	return StructuralShadow
}

// StructuralReport records what each engine concluded about one command, so
// the two can be compared on real traffic before either is trusted over the
// other. It is diagnostic and never compared by the engine.
type StructuralReport struct {
	// RegexRules are the DenyExec rules that matched the command text.
	RegexRules []string `json:"regex_rules,omitempty"`
	// StructuralRules are the CommandRules that proved their condition.
	StructuralRules []string `json:"structural_rules,omitempty"`
	// ArgvRules are DenyExec rules the parsed argv matches although the raw
	// text does not, which is a user rule that quoting had been defeating.
	ArgvRules []string `json:"argv_rules,omitempty"`
	// WouldVeto names a regex rule that a structural rule proved clean. In
	// shadow this is the whole point of the exercise: it is the list of
	// verdicts that will flip from block to allow when enforce is turned on,
	// and every distinct one deserves a human read before that happens.
	WouldVeto string `json:"would_veto,omitempty"`
}

// CommandRule matches a parsed invocation rather than raw command text.
//
// It lives in its own rule set, not in DenyExec, because Load replaces a rule
// set wholesale when the user's file names it. A repo that adds one deny_exec
// rule would otherwise silently delete every structural rule too, including
// ones shipped after that config was written.
//
// The conditions combine as: Command AND AnyFlag AND (any enabled target
// condition). An empty Command or AnyFlag is not a wildcard, it is "do not
// test this"; a rule with no target condition never fires.
type CommandRule struct {
	Name    string `json:"name"`
	Control string `json:"control"`
	Reason  string `json:"reason"`

	// Command lists argv[0] basenames, compared after the analyzer has
	// unwrapped sudo, sh -c, busybox and the rest.
	Command []string `json:"command"`

	// AnyFlag fires when any argv element is one of these. A short cluster
	// counts: "-rf" satisfies both "-r" and "-f". Anything after "--" is an
	// operand and is never read as a flag.
	AnyFlag []string `json:"any_flag"`

	// BroadTarget fires when a resolved operand names the filesystem root, the
	// current directory, or escapes upward through a ".." component. This is
	// path arithmetic, which is the thing a regex cannot do and the reason the
	// text rule needs a structural twin.
	BroadTarget bool `json:"broad_target"`

	// OperandOutsideRoot fires when a resolved operand lands outside the
	// project root, and only when the repo opted in with
	// restrict_deletes_to_root. Deleting outside the tree is ordinary in a
	// container or in CI, so this is off by default, like restrict_writes_to_root.
	OperandOutsideRoot bool `json:"operand_outside_root"`

	// OperandWrites fires when a resolved operand is a path the write rules
	// would refuse. It asks the file gate rather than restating its patterns,
	// so `rm .claude/settings.json` and a declared write to the same file get
	// the same answer, and neither can drift from the other.
	OperandWrites bool `json:"operand_writes"`

	// Vetoes names the DenyExec rules whose deny this rule may overturn, and
	// only on ProofClean. Empty means union-only: the rule can add a deny and
	// can never remove one.
	Vetoes []string `json:"vetoes"`
}

// Disabled reports whether the named rule was switched off in the policy. This
// is the escape hatch for a structural rule that misfires on a repo, so the
// answer is never "downgrade the binary".
func (p *Policy) Disabled(name string) bool {
	for _, n := range p.DisableRules {
		if n == name {
			return true
		}
	}
	return false
}
