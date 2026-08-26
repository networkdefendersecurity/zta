package sandbox

// This file holds the option type shared by all platforms. PATH interception is
// implemented on Unix with a Windows stub.

// Options configures a PATH-intercepted run.
type Options struct {
	PolicyFile string // optional JSON policy override
	Root       string // project root for policy-integrity scoping
}
