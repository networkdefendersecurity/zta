package engine

import (
	"testing"

	"github.com/networkdefendersecurity/zta/internal/policy"
)

// The guard runs on the hot path of every tool call, as a fresh process. The
// budget is p99 under 10ms end to end.
//
// Measured on this repo, 180 invocations: median 2.43ms, p95 3.32ms, p99
// 4.12ms. Of that, Compile costs ~262µs and Evaluate ~20µs, so the Go work is
// roughly 7% and process start is the rest.
//
// That measurement settled an open question. Compile does dominate Evaluate, by
// more than ten to one, and hoisting the default patterns to package init was
// the obvious next move. It is not worth doing: the guard is a fresh process
// per call, so an init-time compile is paid exactly as often as Compile is, and
// caching them across calls would buy about 6% of a budget already met at 40%.
// The cost would be mutable global state in the component that decides whether
// a command runs. Measure before optimizing, and then believe the measurement.

// BenchmarkLoad measures what every invocation pays before it evaluates
// anything: building the default policy and compiling its patterns.
func BenchmarkLoad(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		p := policy.Default()
		if err := p.Compile(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEvaluateExec(b *testing.B) {
	for _, tc := range []struct{ name, cmd string }{
		{"allow", "go test ./..."},
		{"block", "rm -rf /"},
		{"structural", "rm -rf -- /"},
		{"veto", "git commit -m 'do not rm -rf / ever'"},
		{"heredoc", "git commit -m \"$(cat <<'EOF'\nlong message body\nEOF\n)\""},
	} {
		b.Run(tc.name, func(b *testing.B) {
			p := policy.Default()
			if err := p.Compile(); err != nil {
				b.Fatal(err)
			}
			p.ProjectRoot = "/repo"
			ev := policy.Event{Action: policy.ActionExec, Command: tc.cmd, Shell: "posix"}
			b.ReportAllocs()
			for b.Loop() {
				Evaluate(p, &ev)
			}
		})
	}
}

func BenchmarkEvaluateWrite(b *testing.B) {
	p := policy.Default()
	if err := p.Compile(); err != nil {
		b.Fatal(err)
	}
	p.ProjectRoot = "/repo"
	ev := policy.Event{Action: policy.ActionFileWrite, Path: "internal/engine/engine.go", Content: "package engine"}
	b.ReportAllocs()
	for b.Loop() {
		Evaluate(p, &ev)
	}
}
