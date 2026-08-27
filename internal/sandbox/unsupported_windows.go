//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"os"
)

// PATH interception relies on Unix process semantics and is not available on
// Windows. Supported harness hooks remain the primary enforcement path.
var errWindowsInterception = errors.New("PATH interception (zta run) is not supported on Windows; use harness hook integration")

func Run(argv []string, opts Options) (int, error) { return 2, errWindowsInterception }

func Shim(name string, args []string) int {
	fmt.Fprintln(os.Stderr, "zta: __shim is not supported on Windows")
	return 2
}
