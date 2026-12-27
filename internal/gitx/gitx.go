// Package gitx holds the shared git-hardening argument set.
// Every git invocation LocalCI makes over repo-controlled input
// (review, fingerprint, hermetic cache, serve) must go through
// Args so repo .git/config cannot execute commands (hooks,
// fsmonitor, pager, credential/askpass helpers, ssh command,
// ext:: transport) or alter parsed output (textconv / external
// diff drivers). -c has the highest config precedence, so repo
// config cannot re-enable any of these.
package gitx

// Neutralisers are the -c overrides applied to every git call.
func Neutralisers() []string {
	return []string{
		"-c", "core.fsmonitor=",
		"-c", "core.pager=cat",
		"-c", "core.quotepath=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.sshCommand=",
		"-c", "core.askPass=",
		"-c", "credential.helper=",
		"-c", "protocol.ext.allow=never",
	}
}

// Args returns the full git argv (without the "git" binary):
// optional -C dir, the neutralisers, then the caller's args with
// --no-textconv --no-ext-diff injected after a diff/log/show
// subcommand so repo-configured diff drivers never run.
func Args(dir string, args ...string) []string {
	var full []string
	if dir != "" {
		full = append(full, "-C", dir)
	}
	full = append(full, Neutralisers()...)
	if len(args) > 0 {
		switch args[0] {
		case "diff", "log", "show":
			full = append(full, args[0], "--no-textconv", "--no-ext-diff")
			full = append(full, args[1:]...)
			return full
		}
	}
	return append(full, args...)
}
