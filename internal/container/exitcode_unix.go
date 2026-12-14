//go:build !windows

package container

import (
	"os/exec"
	"syscall"
)

// normalizeExitCode maps a docker process outcome to a
// non-negative exit code: signal deaths become 128+signal
// (the shell convention), never the -1 exec reports.
func normalizeExitCode(ee *exec.ExitError) int {
	code := ee.ExitCode()
	if code >= 0 {
		return code
	}
	if ws, ok := ee.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return 1
}
