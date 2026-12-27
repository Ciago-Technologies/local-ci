package review

// Security trust boundaries (pre-Phase-4 audit fixes, Batch A).
//
// LocalCI Review runs in CI on PR-head checkouts: repo-committed
// files (.localci/review.yaml, learnings, diff paths, symlinks,
// git config) and model output are all attacker-influenced when a
// PR is hostile. The helpers in this file are the boundary:
//
//   - safeJoin + bounded, symlink-refusing repo file IO, so diff
//     paths cannot escape the repo or read/write through links.
//   - Hardened git invocations (validated refs, --end-of-options,
//     repo git config neutralised, scrubbed env, timeouts).
//   - Scrubbed subprocess environments (linters, vet, probes never
//     inherit CI tokens).
//   - Provider URL validation + SSRF-safe dialling (https except
//     loopback, private/link-local blocked at dial time unless
//     LOCALCI_REVIEW_ALLOW_PRIVATE=1, same-host redirects only).
//   - Secret redaction for evidence at rest, at render, and in
//     prompts sent to non-loopback providers.
//   - Suggestion guards (size/fence caps, sensitive-path one-click
//     only after fix verification).

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// --- Path containment -------------------------------------------------

var (
	errPathEscape = errors.New("path escapes repository root")
	errSymlink    = errors.New("path involves a symlink")
	errTooLarge   = errors.New("file exceeds size cap")
	errNotRegular = errors.New("not a regular file")
)

// safeJoin joins a repo-relative slash path onto root, rejecting
// absolute paths and ".." escapes. The result is guaranteed to be
// root itself or lexically inside root.
func safeJoin(root, path string) (string, error) {
	if strings.ContainsRune(path, '\x00') {
		return "", errPathEscape
	}
	p := filepath.FromSlash(path)
	if filepath.IsAbs(p) || strings.HasPrefix(path, "/") {
		return "", errPathEscape
	}
	// Windows volume-relative paths (C:foo) and drive absolutes.
	if vol := filepath.VolumeName(p); vol != "" {
		return "", errPathEscape
	}
	clean := filepath.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errPathEscape
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absRoot, clean)
	rel, err := filepath.Rel(absRoot, joined)
	if err != nil {
		return "", errPathEscape
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errPathEscape
	}
	return joined, nil
}

// validRepoPath reports whether a diff path is lexically inside
// the repo (no absolute path, no ".." escape, no NUL).
func validRepoPath(path string) bool {
	if path == "" || strings.ContainsRune(path, '\x00') || strings.HasPrefix(path, "/") {
		return false
	}
	p := filepath.FromSlash(path)
	if filepath.IsAbs(p) || filepath.VolumeName(p) != "" {
		return false
	}
	clean := filepath.Clean(p)
	return clean != ".." && !strings.HasPrefix(clean, ".."+string(filepath.Separator))
}

// symlinkComponent reports whether any existing component of
// root/rel (including the final component) is a symlink.
func symlinkComponent(root, rel string) bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return true
	}
	cur := absRoot
	for _, part := range strings.Split(filepath.Clean(filepath.FromSlash(rel)), string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return false // does not exist (yet): nothing to follow
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// readBoundedFile reads a regular file with a size cap checked
// before and during the read. When refuseSymlink is set, a symlink
// final component is rejected; otherwise the link target must be a
// regular file within the cap.
func readBoundedFile(path string, capBytes int64, refuseSymlink bool) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if refuseSymlink {
			return nil, errSymlink
		}
		info, err = os.Stat(path)
		if err != nil {
			return nil, err
		}
	}
	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}
	if info.Size() > capBytes {
		return nil, errTooLarge
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, capBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > capBytes {
		return nil, errTooLarge
	}
	return data, nil
}

// readRepoFileBounded reads a repo file through safeJoin with
// symlink refusal and a size cap.
func readRepoFileBounded(root, path string, capBytes int64) (string, error) {
	joined, err := safeJoin(root, path)
	if err != nil {
		return "", err
	}
	if symlinkComponent(root, path) {
		return "", errSymlink
	}
	data, err := readBoundedFile(joined, capBytes, true)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ensureSafeDir creates root/relDir (a slash path) component by
// component, refusing to traverse or create through symlinks.
func ensureSafeDir(root, relDir string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	cur := absRoot
	clean := filepath.Clean(filepath.FromSlash(relDir))
	if clean == "." {
		return absRoot, nil
	}
	for _, part := range strings.Split(clean, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		switch {
		case err == nil:
			if info.Mode()&os.ModeSymlink != 0 {
				return "", errSymlink
			}
			if !info.IsDir() {
				return "", fmt.Errorf("%s exists and is not a directory", cur)
			}
		case os.IsNotExist(err):
			if err := os.Mkdir(cur, 0o755); err != nil {
				return "", err
			}
		default:
			return "", err
		}
	}
	return cur, nil
}

// writeRepoFileSafe writes data to root/path, refusing symlink
// components and symlink targets, creating parent directories
// safely. Existing files keep their permission bits.
func writeRepoFileSafe(root, path string, data []byte, perm os.FileMode) error {
	joined, err := safeJoin(root, path)
	if err != nil {
		return err
	}
	dir := filepath.Dir(filepath.FromSlash(path))
	if dir != "." && dir != "" {
		if _, err := ensureSafeDir(root, filepath.ToSlash(dir)); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(joined); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errSymlink
		}
		if info.IsDir() {
			return fmt.Errorf("%s is a directory", joined)
		}
		perm = info.Mode().Perm()
	}
	// Write via a temp file in the same directory + rename, so a
	// symlink planted at the target between check and write is
	// replaced rather than followed (rename replaces the link).
	tmp := joined + ".localci-tmp"
	if info, err := os.Lstat(tmp); err == nil && info.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(tmp)
	}
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, joined); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// writeFileSafeAbs is writeRepoFileSafe for an already-joined
// absolute path inside a trusted temp root (fix verification).
func writeFileSafeAbs(root, path string, data []byte, perm os.FileMode) error {
	return writeRepoFileSafe(root, path, data, perm)
}

// --- Subprocess environment + timeouts --------------------------------

const (
	probeTimeout  = 5 * time.Second
	gitTimeout    = 30 * time.Second
	linterTimeout = 120 * time.Second
	vetTimeout    = 120 * time.Second
)

// scrubbedEnv builds a minimal environment for subprocesses that
// run over repo-controlled input (linters, vet, python compile,
// version probes, git). CI tokens and API keys never pass through.
func scrubbedEnv(extra ...string) []string {
	env := []string{}
	add := func(key, val string) {
		if val != "" {
			env = append(env, key+"="+val)
		}
	}
	add("PATH", os.Getenv("PATH"))
	home := os.Getenv("HOME")
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	add("HOME", home)
	tmp := os.Getenv("TMPDIR")
	if tmp == "" {
		tmp = os.TempDir()
	}
	add("TMPDIR", tmp)
	if runtime.GOOS == "windows" {
		add("SYSTEMROOT", os.Getenv("SYSTEMROOT"))
		add("WINDIR", os.Getenv("WINDIR"))
		add("PATHEXT", os.Getenv("PATHEXT"))
		add("USERPROFILE", os.Getenv("USERPROFILE"))
		add("ComSpec", os.Getenv("ComSpec"))
	}
	env = append(env, extra...)
	return env
}

// goToolEnv is scrubbedEnv plus the Go toolchain necessities for
// `go vet` / Go linters. GOPROXY=off keeps repo code from pulling
// (or exfiltrating via) network fetches during analysis.
// CGO_ENABLED=0 keeps analysis from invoking a C compiler over
// repo-controlled cgo directives/preambles.
func goToolEnv() []string {
	extra := []string{"GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "CGO_ENABLED=0", "GIT_TERMINAL_PROMPT=0"}
	if v := os.Getenv("GOCACHE"); v != "" {
		extra = append(extra, "GOCACHE="+v)
	}
	if v := os.Getenv("GOPATH"); v != "" {
		extra = append(extra, "GOPATH="+v)
	}
	return scrubbedEnv(extra...)
}

// runScrubbed runs a command with a scrubbed env and a timeout,
// returning combined stdout (stderr discarded unless combined).
func runScrubbed(timeout time.Duration, dir, name string, env []string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.WaitDelay = 2 * time.Second
	return cmd.Output()
}

// --- Git hardening ------------------------------------------------------

// gitNeutralisers override repo .git/config values that can
// execute commands or alter parsed output. -c has the highest
// precedence in git config, so repo config cannot re-enable them.
// (diff.external is neutralised with --no-ext-diff on diff
// invocations instead: `-c diff.external=` makes git try to run
// an empty command.)
var gitNeutralisers = []string{
	"-c", "core.fsmonitor=",
	"-c", "core.pager=cat",
	"-c", "core.quotepath=false",
	"-c", "credential.helper=",
}

// gitRun runs a hardened git command (neutralised repo config,
// scrubbed env — no GIT_DIR/GIT_WORK_TREE inheritance, no tokens —
// 30s timeout) and returns stdout.
func gitRun(dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	full := append([]string{"-C", dir}, gitNeutralisers...)
	full = append(full, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = scrubbedEnv("GIT_TERMINAL_PROMPT=0")
	cmd.WaitDelay = 2 * time.Second
	return cmd.Output()
}

var hex40Re = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// is40Hex reports whether s is a full SHA-1 commit id.
func is40Hex(s string) bool { return hex40Re.MatchString(s) }

// validGitRef validates a ref that will be embedded in rev ranges
// and show operands: no leading dash (option injection), no ".."
// (range rewriting), no ":" (show-operand splitting), no
// whitespace or control characters.
func validGitRef(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, ":") {
		return false
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

// commitReachable reports whether sha is a 40-hex commit present
// in the repo at dir.
func commitReachable(dir, sha string) bool {
	if dir == "" || !is40Hex(sha) {
		return false
	}
	_, err := gitRun(dir, "cat-file", "-e", sha+"^{commit}")
	return err == nil
}

// refReachable reports whether ref resolves to a commit in dir.
func refReachable(dir, ref string) bool {
	if dir == "" || !validGitRef(ref) {
		return false
	}
	_, err := gitRun(dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

// gitShowFile returns a file's content at a ref, or ok=false when
// the ref or file does not exist.
func gitShowFile(dir, ref, path string) (string, bool) {
	if !validGitRef(ref) || !validRepoPath(path) {
		return "", false
	}
	out, err := gitRun(dir, "show", "--end-of-options", ref+":"+path)
	if err != nil {
		return "", false
	}
	return string(out), true
}

// --- Provider URL validation + SSRF-safe HTTP ---------------------------

// isLoopbackHost reports whether host is localhost or a loopback IP.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// validateProviderURL enforces the model-endpoint URL policy:
// https everywhere except loopback http; no userinfo, query or
// fragment (all three are credential/parameter smuggling vectors).
func validateProviderURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("base_url is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("base_url %q: %w", raw, err)
	}
	if u.Host == "" {
		return fmt.Errorf("base_url %q: missing host", raw)
	}
	if u.User != nil {
		return fmt.Errorf("base_url %q: userinfo is not allowed", raw)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return fmt.Errorf("base_url %q: query string is not allowed", raw)
	}
	if u.Fragment != "" {
		return fmt.Errorf("base_url %q: fragment is not allowed", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("base_url %q: http is only allowed for loopback hosts; use https", raw)
		}
	default:
		return fmt.Errorf("base_url %q: scheme must be https (http only for loopback)", raw)
	}
	return nil
}

// validateAPIBase enforces the PR-platform API base policy: same
// shape as provider URLs (https, http only for loopback tests).
func validateAPIBase(raw string) error {
	if err := validateProviderURL(raw); err != nil {
		return fmt.Errorf("API base: %w", err)
	}
	return nil
}

func allowPrivateDestinations() bool {
	return os.Getenv("LOCALCI_REVIEW_ALLOW_PRIVATE") == "1"
}

// checkDialIP rejects private/link-local/multicast/unspecified
// destinations. Loopback is always allowed (local Ollama).
func checkDialIP(ip netip.Addr) error {
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return nil
	}
	if allowPrivateDestinations() {
		return nil
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("blocked %s destination %s (set LOCALCI_REVIEW_ALLOW_PRIVATE=1 to allow private endpoints)",
			"private/link-local", ip)
	}
	// 0.0.0.0/8 ("this host"), 192.0.0.0/24 and 100.64.0.0/10
	// (RFC 6598 shared address space) are not covered by
	// IsPrivate but must never be dialled as model endpoints.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 0 || (b[0] == 192 && b[1] == 0 && b[2] == 0) ||
			(b[0] == 100 && b[1]&0xc0 == 64) {
			return fmt.Errorf("blocked private/link-local destination %s (set LOCALCI_REVIEW_ALLOW_PRIVATE=1 to allow private endpoints)", ip)
		}
	}
	return nil
}

// secureDialContext resolves the host itself and dials only IPs
// that pass checkDialIP, closing DNS-rebinding/SSRF holes that a
// URL-string check cannot. TLS ServerName still comes from the
// URL host (http.Transport handles the handshake after dial).
func secureDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	if ip, err := netip.ParseAddr(host); err == nil {
		if err := checkDialIP(ip); err != nil {
			return nil, err
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no addresses for %s", host)
	}
	var lastErr error
	for _, ipa := range ips {
		ip, ok := netip.AddrFromSlice(ipa.IP)
		if !ok {
			continue
		}
		if err := checkDialIP(ip); err != nil {
			lastErr = err
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no usable addresses for %s", host)
}

// effectivePort returns the URL's port, defaulting by scheme.
func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// sameHostRedirect allows redirects only within the original
// host:port and never downgrades https to http (loopback
// excepted), so a credentialed request cannot be bounced to
// another origin — including another service on the same host.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("too many redirects")
	}
	orig := via[0].URL
	if !strings.EqualFold(req.URL.Hostname(), orig.Hostname()) || effectivePort(req.URL) != effectivePort(orig) {
		return fmt.Errorf("blocked cross-host redirect to %s", req.URL.Host)
	}
	if orig.Scheme == "https" && req.URL.Scheme != "https" && !isLoopbackHost(req.URL.Hostname()) {
		return fmt.Errorf("blocked https downgrade redirect to %s", req.URL)
	}
	return nil
}

// newSecureClient builds the HTTP client for model/embeddings
// traffic: SSRF-safe dialling, no proxy (a proxy would resolve
// the target out of sight of the dial check), same-host
// redirects, TLS 1.2+.
func newSecureClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           secureDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   30 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	return &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: sameHostRedirect}
}

// isLoopbackURL reports whether a base URL points at loopback.
// Unparseable URLs are treated as non-loopback (redact/block
// rather than trust).
func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

// --- Secret redaction ---------------------------------------------------

var (
	// secretAssignValueRe captures the name and separator so the
	// value can be replaced while keeping readable context:
	// `api_key = "***"`. Covers =, :=, JSON "key": "…" and
	// backtick strings. The name is validated with
	// sensitiveSecretName so stripeKey redacts but monkey does not.
	secretAssignValueRe = regexp.MustCompile("(?i)([\"']?([A-Za-z_][\\w-]*)[\"']?\\s*(?::=|:|=)\\s*)[\"'`][^\"'`]*[\"'`]")
	secretAssignBareRe  = regexp.MustCompile(`(?i)(["']?([A-Za-z_][\w-]*)["']?\s*(?::=|:|=)\s*)[A-Za-z0-9_\-./+]{12,}`)
	bearerRe            = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}`)
	tokenFormatRes      = []*regexp.Regexp{
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
		regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{20,}`),
		regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]{16,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9_\-]{20,}`),
		regexp.MustCompile(`[sr]k_(live|test)_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9\-]{10,}`),
		regexp.MustCompile(`AIza[0-9A-Za-z_\-]{30,}`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`),
		regexp.MustCompile(`BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY`),
	}
)

// RedactSecrets replaces secret values with "***" while keeping
// enough surrounding context to understand the finding.
func RedactSecrets(s string) string {
	if s == "" {
		return s
	}
	out := secretAssignValueRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretAssignValueRe.FindStringSubmatch(m)
		if sub == nil || !sensitiveSecretName(sub[2]) {
			return m
		}
		return sub[1] + `"***"`
	})
	out = bearerRe.ReplaceAllString(out, `$1***`)
	for _, re := range tokenFormatRes {
		out = re.ReplaceAllString(out, "***")
	}
	out = secretAssignBareRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := secretAssignBareRe.FindStringSubmatch(m)
		if sub == nil || !sensitiveSecretName(sub[2]) {
			return m
		}
		return sub[1] + "***"
	})
	return out
}

// containsSecret reports whether text matches any secret pattern
// the redactor handles.
func containsSecret(s string) bool {
	return RedactSecrets(s) != s
}

// scrubFinding returns a copy of f with secret values redacted
// from every rendered field.
func scrubFinding(f Finding) Finding {
	f.Evidence = RedactSecrets(f.Evidence)
	f.Suggestion = RedactSecrets(f.Suggestion)
	f.Title = RedactSecrets(f.Title)
	f.MissingFact = RedactSecrets(f.MissingFact)
	f.FixNote = RedactSecrets(f.FixNote)
	return f
}

// scrubResult returns a copy of res with all findings and
// model-written summaries scrubbed, for render/storage boundaries.
func scrubResult(res Result) Result {
	out := res
	out.Findings = make([]Finding, len(res.Findings))
	for i, f := range res.Findings {
		out.Findings[i] = scrubFinding(f)
	}
	if len(res.ChangeSummary) > 0 {
		out.ChangeSummary = make([]FileSummary, len(res.ChangeSummary))
		for i, fs := range res.ChangeSummary {
			fs.Summary = RedactSecrets(fs.Summary)
			out.ChangeSummary[i] = fs
		}
	}
	return out
}

// --- Suggestion guards --------------------------------------------------

const (
	maxSuggestionLines = 200
	maxSuggestionBytes = 32 * 1024
)

// sanitizeSuggestion validates a model suggestion for apply/post:
// size caps, and fence handling — a suggestion that is entirely
// one fenced code block has its fence markers stripped; a
// suggestion containing fences anywhere else is rejected (fences
// break out of suggestion blocks and markdown rendering).
func sanitizeSuggestion(s string) (string, bool) {
	trimmed := strings.TrimSuffix(s, "\n")
	if strings.TrimSpace(trimmed) == "" {
		return "", false
	}
	if strings.Contains(trimmed, "```") {
		lines := strings.Split(trimmed, "\n")
		if len(lines) >= 2 && strings.HasPrefix(strings.TrimSpace(lines[0]), "```") &&
			strings.TrimSpace(lines[len(lines)-1]) == "```" {
			inner := strings.Join(lines[1:len(lines)-1], "\n")
			if strings.Contains(inner, "```") {
				return "", false
			}
			trimmed = inner
		} else {
			return "", false
		}
	}
	if len(trimmed) > maxSuggestionBytes {
		return "", false
	}
	if strings.Count(trimmed, "\n")+1 > maxSuggestionLines {
		return "", false
	}
	if strings.TrimSpace(trimmed) == "" {
		return "", false
	}
	return trimmed, true
}

// OneClickAllowed reports whether a finding may be posted as a
// one-click suggestion: confirmed, evidence-ready, sanitised, and
// — on sensitive paths — fix-verified.
func OneClickAllowed(f Finding) bool {
	if f.State != StateConfirmed || !f.SuggestionReady {
		return false
	}
	if _, ok := sanitizeSuggestion(f.Suggestion); !ok {
		return false
	}
	if SensitivePath(f.File) && !f.FixVerified {
		return false
	}
	return true
}
