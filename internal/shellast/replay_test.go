package shellast

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
)

// guarded is the set of commands the current policy actually has rules about.
// An unresolved word only forces a prompt when it sits in a position some rule
// guards, so counting unresolved words anywhere overstates the ask rate badly:
// `ls *.go` has an unresolved word and no rule cares.
var guarded = map[string]bool{
	"rm": true, "mv": true, "cp": true, "dd": true, "ln": true,
	"chmod": true, "chown": true, "truncate": true, "tee": true,
	"install": true, "shred": true, "git": true,
}

// TestReplayAuditLog is a measurement harness, not an assertion. Point
// ZTA_REPLAY at an audit.jsonl and run:
//
//	go test ./internal/shellast/ -run TestReplayAuditLog -v
//
// Commands recorded at the audit log's 512-byte cap are counted separately.
// They are cut mid-quote, so they fail to parse for a reason that has nothing
// to do with the command the user actually ran.
func TestReplayAuditLog(t *testing.T) {
	path := os.Getenv("ZTA_REPLAY")
	if path == "" {
		t.Skip("set ZTA_REPLAY to an audit.jsonl path")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var total, clipped, parseErr, resolved, unresolvedAny, unresolvedGuarded int
	reasons := map[string]int{}
	guardedReasons := map[string]int{}
	var parseErrExamples, guardedExamples []string

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		var rec struct {
			Action  string `json:"action"`
			Command string `json:"command"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			continue
		}
		if rec.Action != "exec" || rec.Command == "" {
			continue
		}
		total++
		// The audit log appends an ellipsis when it clips at 512 bytes.
		if strings.HasSuffix(rec.Command, "…") {
			clipped++
			continue
		}
		res, err := Parse(rec.Command)
		if err != nil {
			parseErr++
			if len(parseErrExamples) < 6 {
				parseErrExamples = append(parseErrExamples, trunc(rec.Command))
			}
			continue
		}
		anyBad, guardedBad := false, false
		for _, in := range res.Invocations {
			name, _ := in.Name()
			isGuarded := guarded[basename(name)]
			for _, a := range in.Argv {
				if a.Resolution == Resolved {
					continue
				}
				anyBad = true
				reasons[a.Reason]++
				if isGuarded {
					guardedBad = true
					guardedReasons[a.Reason]++
				}
			}
		}
		switch {
		case guardedBad:
			unresolvedGuarded++
			unresolvedAny++
			if len(guardedExamples) < 8 {
				guardedExamples = append(guardedExamples, trunc(rec.Command))
			}
		case anyBad:
			unresolvedAny++
		default:
			resolved++
		}
	}

	usable := total - clipped
	pct := func(n int) string {
		if usable == 0 {
			return "0%"
		}
		return fmt.Sprintf("%.1f%%", 100*float64(n)/float64(usable))
	}
	t.Logf("exec records: %d   clipped by the 512-byte log cap (excluded): %d", total, clipped)
	t.Logf("usable commands: %d", usable)
	t.Logf("  fully resolved:                %5d  %s", resolved, pct(resolved))
	t.Logf("  unresolved, unguarded command: %5d  %s   (no rule cares; would still Allow)",
		unresolvedAny-unresolvedGuarded, pct(unresolvedAny-unresolvedGuarded))
	t.Logf("  unresolved, GUARDED command:   %5d  %s   <- the real Ask rate", unresolvedGuarded, pct(unresolvedGuarded))
	t.Logf("  parse errors:                  %5d  %s   <- would Deny", parseErr, pct(parseErr))

	dump := func(label string, m map[string]int) {
		type kv struct {
			k string
			v int
		}
		var rs []kv
		for k, v := range m {
			rs = append(rs, kv{k, v})
		}
		sort.Slice(rs, func(i, j int) bool { return rs[i].v > rs[j].v })
		t.Log(label)
		for _, r := range rs {
			t.Logf("  %-28s %d", r.k, r.v)
		}
	}
	dump("unresolved reasons (all commands):", reasons)
	dump("unresolved reasons (guarded commands only):", guardedReasons)

	if len(parseErrExamples) > 0 {
		t.Log("parse-error examples (unclipped):")
		for _, e := range parseErrExamples {
			t.Logf("  %s", e)
		}
	}
	if len(guardedExamples) > 0 {
		t.Log("would-Ask examples:")
		for _, e := range guardedExamples {
			t.Logf("  %s", e)
		}
	}
}

func trunc(s string) string {
	if len(s) > 90 {
		return s[:90] + "…"
	}
	return s
}
