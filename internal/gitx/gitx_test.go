package gitx

import (
	"strings"
	"testing"
)

// Finding 7: shared git hardening.
func TestArgsHardening(t *testing.T) {
	joined := strings.Join(Args("/repo", "log", "--format=%s", "a..b"), " ")
	for _, want := range []string{
		"-C /repo", "core.hooksPath=/dev/null", "core.sshCommand=",
		"core.askPass=", "protocol.ext.allow=never", "credential.helper=",
		"core.fsmonitor=", "log --no-textconv --no-ext-diff",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("git args missing %q: %s", want, joined)
		}
	}
	for _, sub := range []string{"diff", "show"} {
		j := strings.Join(Args("/repo", sub, "HEAD"), " ")
		if !strings.Contains(j, sub+" --no-textconv --no-ext-diff") {
			t.Errorf("%s missing textconv/ext-diff guards: %s", sub, j)
		}
	}
	// Non-diff subcommands get neutralisers but no diff flags.
	j := strings.Join(Args("/repo", "status", "--porcelain"), " ")
	if strings.Contains(j, "--no-textconv") {
		t.Errorf("status got diff flags: %s", j)
	}
	// Empty dir: no -C.
	if strings.Contains(strings.Join(Args("", "clone", "x", "y"), " "), "-C ") {
		t.Error("empty dir produced -C")
	}
}
