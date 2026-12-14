//go:build windows

package container

import "os/exec"

// normalizeExitCode maps a docker process outcome to a
// non-negative exit code. Windows has no signal deaths in the
// Unix sense; a negative code becomes 1.
func normalizeExitCode(ee *exec.ExitError) int {
	code := ee.ExitCode()
	if code >= 0 {
		return code
	}
	return 1
}
