package review

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// DiffOptions selects which diff to review.
type DiffOptions struct {
	Dir    string // repo root
	Staged bool   // --cached
	Base   string // base ref: diff Base...HEAD
	// FromSHA, when set (incremental PR re-review), diffs FromSHA..HEAD.
	FromSHA string
}

// GitDiff runs git diff and returns the raw unified diff. Refs
// are validated (FromSHA must be a full 40-hex commit id, Base
// must not be option-shaped) and rev ranges sit behind
// --end-of-options, so a hostile ref cannot inject git options.
func GitDiff(opts DiffOptions) (string, error) {
	args := []string{"diff", "--unified=0", "--no-color", "--no-ext-diff"}
	switch {
	case opts.FromSHA != "":
		if !is40Hex(opts.FromSHA) {
			return "", fmt.Errorf("git diff: FromSHA %q is not a 40-hex commit id", opts.FromSHA)
		}
		args = append(args, "--end-of-options", opts.FromSHA+"..HEAD")
	case opts.Staged:
		args = append(args, "--cached", "--end-of-options")
	case opts.Base != "":
		if !validGitRef(opts.Base) {
			return "", fmt.Errorf("git diff: invalid base ref %q", opts.Base)
		}
		args = append(args, "--end-of-options", opts.Base+"...HEAD")
	default:
		args = append(args, "--end-of-options", "HEAD")
	}
	out, err := gitRun(opts.Dir, args...)
	if err != nil {
		return "", fmt.Errorf("git diff: %w", err)
	}
	diff := string(out)
	if opts.FromSHA == "" && !opts.Staged && opts.Base == "" {
		// Working-tree review: `git diff HEAD` never shows
		// untracked files, so a brand-new file would escape
		// review until `git add` (AACR-Bench leg, 10 Dec
		// 2026). Append a synthetic new-file diff for every
		// untracked, non-ignored file.
		diff += untrackedDiffs(opts.Dir)
	}
	return diff, nil
}

// UntrackedFiles lists untracked, non-ignored files in the
// repo (git ls-files --others --exclude-standard), honouring
// .gitignore, .git/info/exclude and global excludes. Returns
// nil outside a git repo.
func UntrackedFiles(dir string) []string {
	out, err := gitRun(dir, "ls-files", "--others", "--exclude-standard", "-z")
	if err != nil {
		return nil
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

// untrackedDiffs renders synthetic new-file unified diffs for
// the repo's untracked files, in the same shape git produces
// for a staged new file, so ParseUnifiedDiff and BuildChangeSet
// treat them uniformly.
func untrackedDiffs(dir string) string {
	var b strings.Builder
	for _, path := range UntrackedFiles(dir) {
		b.WriteString(untrackedDiff(dir, path))
	}
	return b.String()
}

func untrackedDiff(dir, path string) string {
	var b strings.Builder
	b.WriteString("diff --git " + gitDiffPathOperand("a/"+path) + " " + gitDiffPathOperand("b/"+path) + "\n")
	b.WriteString("new file mode 100644\n")
	content, err := readRepoFileBounded(dir, path, maxChangeFileBytes)
	if err != nil {
		if errors.Is(err, errSymlink) || errors.Is(err, errPathEscape) || errors.Is(err, errNotRegular) {
			// Header-only: BuildChangeSet skips it with a
			// reason instead of reading through the link.
			return b.String()
		}
		// Too large or unreadable: surface as binary so the
		// binary check names it instead of silently dropping.
		b.WriteString("Binary files /dev/null and " + gitDiffPathOperand("b/"+path) + " differ\n")
		return b.String()
	}
	if strings.ContainsRune(content, '\x00') {
		b.WriteString("Binary files /dev/null and " + gitDiffPathOperand("b/"+path) + " differ\n")
		return b.String()
	}
	b.WriteString("--- /dev/null\n")
	b.WriteString("+++ " + gitDiffPathOperand("b/"+path) + "\n")
	if content == "" {
		b.WriteString("@@ -0,0 +0,0 @@\n")
		return b.String()
	}
	lines := strings.Split(content, "\n")
	trailingNL := lines[len(lines)-1] == ""
	if trailingNL {
		lines = lines[:len(lines)-1]
	}
	b.WriteString(fmt.Sprintf("@@ -0,0 +1,%d @@\n", len(lines)))
	for _, ln := range lines {
		b.WriteString("+" + ln + "\n")
	}
	if !trailingNL {
		b.WriteString("\\ No newline at end of file\n")
	}
	return b.String()
}

// gitDiffPathOperand renders a diff path operand, C-quoting it
// the way git does when it contains characters that would
// break header parsing (quote, backslash, control, non-ASCII).
func gitDiffPathOperand(p string) string {
	needsQuote := false
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] >= 0x7f || p[i] == '"' || p[i] == '\\' {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return p
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			b.WriteString(fmt.Sprintf("\\%03o", c))
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// HeadSHA returns the current HEAD commit SHA.
func HeadSHA(dir string) string {
	out, err := gitRun(dir, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// RecentCommits returns the most recent commit subjects touching a
// path ("<short-sha> <subject>"), for history-aware review context.
func RecentCommits(dir, path string, n int) []string {
	if n < 1 {
		n = 1
	}
	if n > 100 {
		n = 100
	}
	out, err := gitRun(dir, "log", "-"+strconv.Itoa(n),
		"--format=%h %s", "--end-of-options", "--", path)
	if err != nil {
		return nil
	}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// BaseRefFor returns the git ref holding pre-change file versions
// for a diff mode: the PR/base ref wins over the incremental
// FromSHA (cross-file rules compare against the PR base, never
// the previous head), then FromSHA, then HEAD.
func BaseRefFor(opts DiffOptions) string {
	switch {
	case opts.Base != "":
		return opts.Base
	case opts.FromSHA != "":
		return opts.FromSHA
	default:
		return "HEAD"
	}
}

// BaseContent returns a file's content at a git ref ("" when the
// file did not exist there). The ref is validated and the show
// operand sits behind --end-of-options.
func BaseContent(dir, ref, path string) (string, bool) {
	return gitShowFile(dir, ref, path)
}

var hunkRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// maxHunkStart bounds hunk header line numbers: a start outside
// [0, 10^7] is malformed input, rejected with a clean error
// instead of building findings on absurd line numbers.
const maxHunkStart = 10_000_000

// unquoteGitPath decodes a git C-quoted path ("a/x\303\251y",
// core.quotepath style, including octal escapes) to the real
// path. Unquoted paths pass through unchanged.
func unquoteGitPath(p string) string {
	p = strings.TrimSpace(p)
	if len(p) < 2 || p[0] != '"' {
		return p
	}
	var b []byte
	i := 1
	for i < len(p) {
		c := p[i]
		if c == '"' {
			break
		}
		if c != '\\' || i+1 >= len(p) {
			b = append(b, c)
			i++
			continue
		}
		n := p[i+1]
		switch {
		case n >= '0' && n <= '7':
			v := 0
			j := i + 1
			for j < len(p) && j < i+4 && p[j] >= '0' && p[j] <= '7' {
				v = v*8 + int(p[j]-'0')
				j++
			}
			b = append(b, byte(v))
			i = j
		case n == 'n':
			b = append(b, '\n')
			i += 2
		case n == 't':
			b = append(b, '\t')
			i += 2
		case n == 'a':
			b = append(b, '\a')
			i += 2
		case n == 'b':
			b = append(b, '\b')
			i += 2
		case n == 'f':
			b = append(b, '\f')
			i += 2
		case n == 'r':
			b = append(b, '\r')
			i += 2
		case n == 'v':
			b = append(b, '\v')
			i += 2
		default: // \" \\ and anything else: literal next byte
			b = append(b, n)
			i += 2
		}
	}
	return string(b)
}

// parseDiffGitPath extracts the b-side path from a
// "diff --git a/<path> b/<path>" line, handling C-quoted paths.
func parseDiffGitPath(rest string) string {
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, "\"") {
		// Two quoted strings: "a/..." "b/...". Find the second.
		end := 1
		for end < len(rest) {
			if rest[end] == '\\' {
				end += 2
				continue
			}
			if rest[end] == '"' {
				break
			}
			end++
		}
		second := strings.TrimSpace(rest[min(end+1, len(rest)):])
		p := unquoteGitPath(second)
		return strings.TrimPrefix(p, "b/")
	}
	if idx := strings.Index(rest, " b/"); idx >= 0 {
		return rest[idx+3:]
	}
	return ""
}

// ParseUnifiedDiff parses a unified diff into file diffs with
// added and removed lines and their line numbers. Malformed
// diffs (out-of-range hunk starts) yield no files — callers that
// need the reason use ParseUnifiedDiffChecked.
func ParseUnifiedDiff(diff string) []FileDiff {
	files, err := ParseUnifiedDiffChecked(diff)
	if err != nil {
		return nil
	}
	return files
}

// ParseUnifiedDiffChecked is ParseUnifiedDiff with a clean error
// for malformed hunk headers.
func ParseUnifiedDiffChecked(diff string) ([]FileDiff, error) {
	var files []FileDiff
	var cur *FileDiff
	newLine, oldLine := 0, 0
	oldLeft, newLeft := 0, 0
	inHunk := false
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			if cur != nil {
				files = append(files, *cur)
			}
			cur = &FileDiff{Path: parseDiffGitPath(strings.TrimPrefix(line, "diff --git "))}
			inHunk = false
			continue
		}
		if cur == nil {
			continue
		}
		if !inHunk {
			switch {
			case strings.HasPrefix(line, "new file mode"):
				cur.IsNew = true
				continue
			case strings.HasPrefix(line, "deleted file mode"):
				cur.Deleted = true
				continue
			case strings.HasPrefix(line, "Binary files"), strings.HasPrefix(line, "GIT binary patch"):
				cur.Binary = true
				continue
			case strings.HasPrefix(line, "+++ "):
				// Header position only: a "+++ " line inside a
				// hunk is an added line whose text starts "++".
				p := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
				if idx := strings.IndexByte(p, '\t'); idx >= 0 {
					p = p[:idx]
				}
				p = unquoteGitPath(p)
				if p != "/dev/null" {
					cur.Path = strings.TrimPrefix(p, "b/")
				}
				continue
			case strings.HasPrefix(line, "--- "):
				continue
			}
		}
		if m := hunkRe.FindStringSubmatch(line); m != nil {
			oldStart, _ := strconv.Atoi(m[1])
			newStart, _ := strconv.Atoi(m[3])
			oldCount, newCount := 1, 1
			if m[2] != "" {
				oldCount, _ = strconv.Atoi(m[2])
			}
			if m[4] != "" {
				newCount, _ = strconv.Atoi(m[4])
			}
			if oldStart < 0 || newStart < 0 || oldStart > maxHunkStart || newStart > maxHunkStart ||
				oldCount < 0 || newCount < 0 || oldCount > maxHunkStart || newCount > maxHunkStart {
				return nil, fmt.Errorf("malformed diff: hunk header %q has an out-of-range start/count", line)
			}
			oldLine, newLine = oldStart, newStart
			oldLeft, newLeft = oldCount, newCount
			inHunk = true
			continue
		}
		if !inHunk {
			continue
		}
		switch {
		case strings.HasPrefix(line, "\\"):
			// "\ No newline at end of file" — not a content line;
			// neither counter advances.
			continue
		case strings.HasPrefix(line, "+"):
			cur.AddedLines = append(cur.AddedLines, AddedLine{Line: newLine, Text: line[1:]})
			newLine++
			newLeft--
		case strings.HasPrefix(line, "-"):
			cur.RemovedLines = append(cur.RemovedLines, RemovedLine{Line: oldLine, Text: line[1:], NewLineHint: newLine})
			cur.Removed++
			oldLine++
			oldLeft--
		default:
			// Context line (leading space, or a bare empty line
			// in sloppy diffs): both counters advance.
			newLine++
			oldLine++
			newLeft--
			oldLeft--
		}
		if oldLeft <= 0 && newLeft <= 0 {
			inHunk = false
		}
	}
	if cur != nil {
		files = append(files, *cur)
	}
	return files, nil
}

var lockfileNames = map[string]bool{
	"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
	"go.sum": true, "Cargo.lock": true, "Gemfile.lock": true,
	"composer.lock": true, "poetry.lock": true, "Pipfile.lock": true,
	"flake.lock": true,
}

var generatedMarkers = []string{
	"Code generated", "@generated", "DO NOT EDIT", "auto-generated",
	"Automatically generated",
}

// pathSegments splits a path into lowercased segments.
func pathSegments(path string) []string {
	return strings.Split(strings.ToLower(filepath.ToSlash(path)), "/")
}

// pathTokens splits a path into lowercased word tokens on
// segment and [-_.] boundaries, for segment-aware keyword
// matching: "author-guide" yields [author guide], which does
// not match the keyword "auth".
func pathTokens(path string) []string {
	var out []string
	for _, seg := range pathSegments(path) {
		for _, tok := range strings.FieldsFunc(seg, func(r rune) bool {
			return r == '-' || r == '_' || r == '.' || r == ' '
		}) {
			if tok != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func hasSegment(path, seg string) bool {
	for _, s := range pathSegments(path) {
		if s == seg {
			return true
		}
	}
	return false
}

func hasToken(path string, kws ...string) bool {
	toks := map[string]bool{}
	for _, t := range pathTokens(path) {
		toks[t] = true
	}
	for _, kw := range kws {
		if toks[kw] {
			return true
		}
	}
	return false
}

// IsMigrationPath reports whether a path looks like a DB migration.
// Migrations are never skipped by file selection (Cloudflare rule).
// Matching is segment-aware.
func IsMigrationPath(path string) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(p)
	segs := pathSegments(p)
	for i, s := range segs {
		switch s {
		case "migrations", "migration", "migrate", "liquibase", "flyway":
			return true
		}
		if s == "alembic" && i+1 < len(segs) && segs[i+1] == "versions" {
			return true
		}
		if s == "db" && i+1 < len(segs) && (segs[i+1] == "migrate" || segs[i+1] == "migrations") {
			return true
		}
	}
	if base == "schema.prisma" && hasSegment(p, "prisma") {
		return true
	}
	if strings.HasSuffix(p, "db/schema.rb") {
		return true
	}
	if strings.HasSuffix(base, ".sql") && (hasSegment(p, "migrations") || hasSegment(p, "migration")) {
		return true
	}
	if strings.Contains(base, "liquibase") {
		return true
	}
	return false
}

// sensitiveTokens are whole-token keywords marking a path
// security-sensitive. Token (not substring) matching keeps
// "author-guide.md" and "tokenizer.go" out.
var sensitiveTokens = []string{
	"auth", "authn", "authz", "authentication", "authorization",
	"login", "logout", "jwt", "sso", "saml", "oauth", "oauth2",
	"admin", "iam", "kms", "tls", "ssl", "cert", "certs",
	"certificate", "certificates", "session", "sessions",
	"password", "passwd", "secret", "secrets", "token", "tokens",
	"crypto", "cryptography", "payment", "payments", "billing",
	"checkout", "permission", "permissions", "rbac", "credential",
	"credentials", "security", "private", "keystore", "vault",
	"acl", "policy", "policies",
}

// SensitivePath reports whether a path touches security-sensitive
// areas (auth, payments, crypto, migrations, CI config).
// Matching is segment/token-aware, plus exact CI/infra filenames.
func SensitivePath(path string) bool {
	if IsMigrationPath(path) {
		return true
	}
	p := strings.ToLower(filepath.ToSlash(path))
	base := filepath.Base(p)
	switch {
	case base == ".gitlab-ci.yml" || base == ".gitlab-ci.yaml":
		return true
	case base == "jenkinsfile" || strings.HasPrefix(base, "jenkinsfile."):
		return true
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile."):
		return true
	case strings.HasSuffix(base, ".tf") || strings.HasSuffix(base, ".tfvars"):
		return true
	case base == "azure-pipelines.yml" || base == "azure-pipelines.yaml":
		return true
	}
	if hasSegment(p, ".github") || hasSegment(p, ".circleci") {
		return true // workflow / CI configuration
	}
	return hasToken(p, sensitiveTokens...)
}

// isLocalCIStatePath reports whether path is LocalCI's own
// runtime state under .localci/ (last-review.json, index/,
// history.jsonl, cache/, fixcache/, serve state, probe temps).
// State files are outputs of previous LocalCI runs, never review
// subjects: letting them into the changeset makes the reviewer
// review its own previous output (kit Test 7, 5 Dec 2026: the
// model produced meta-findings on last-review.json). The three
// committed team files (review.yaml, learnings.yaml,
// quarantine.yaml) stay reviewable — they are configuration the
// team owns, and config changes are already surfaced separately.
func isLocalCIStatePath(path string) bool {
	p := filepath.ToSlash(path)
	if strings.HasPrefix(filepath.Base(p), ".localci-case-") {
		return true // case-sensitivity probe temp (repo root)
	}
	if p != ".localci" && !strings.HasPrefix(p, ".localci/") {
		return false
	}
	switch p {
	case ".localci/review.yaml", ".localci/learnings.yaml", ".localci/quarantine.yaml":
		return false
	}
	return true
}

// skipReason returns why a file is skipped by deterministic
// selection, or "" to review it.
func skipReason(fd FileDiff) string {
	if isLocalCIStatePath(fd.Path) {
		return "localci state file"
	}
	if fd.Binary {
		return "binary file"
	}
	if fd.Deleted && len(fd.AddedLines) == 0 {
		return "deleted file"
	}
	if IsMigrationPath(fd.Path) {
		return "" // migrations are never filtered out
	}
	base := filepath.Base(fd.Path)
	if lockfileNames[base] {
		return "lockfile"
	}
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.css") ||
		strings.HasSuffix(base, ".map") {
		return "minified/generated asset"
	}
	for _, seg := range []string{"vendor/", "node_modules/", "third_party/", ".git/"} {
		if strings.HasPrefix(fd.Path, seg) || strings.Contains(fd.Path, "/"+seg) {
			return "vendored code"
		}
	}
	if len(fd.AddedLines) == 0 && fd.Removed == 0 {
		return "no added lines"
	}
	if fd.Content != "" {
		head := fd.Content
		if len(head) > 2000 {
			head = head[:2000]
		}
		for _, m := range generatedMarkers {
			if strings.Contains(head, m) {
				return "generated file"
			}
		}
	}
	return ""
}

// maxChangeFileBytes caps repo file reads during change-set
// construction; larger files are skipped with a note rather than
// loaded into memory (and the model prompt).
const maxChangeFileBytes = 2 << 20

// BuildChangeSet parses a diff, loads file contents, applies
// deterministic selection and config include/exclude, and assigns
// a risk tier. File reads go through safeJoin with symlink
// refusal and a size cap: a hostile diff cannot make the reviewer
// read outside the repo or through a planted symlink.
func BuildChangeSet(dir, diff string, cfg Config) ChangeSet {
	parsed, perr := ParseUnifiedDiffChecked(diff)
	cs := ChangeSet{HeadSHA: HeadSHA(dir)}
	if perr != nil {
		cs.ParseError = perr.Error()
		cs.Skipped = append(cs.Skipped, "diff ("+perr.Error()+")")
		cs.Tier = RiskTierFor(0, 0, false)
		return cs
	}
	sensitive := false
	untrackedSet := map[string]bool{}
	for _, p := range UntrackedFiles(dir) {
		untrackedSet[p] = true
	}
	for _, fd := range parsed {
		path := fd.Path
		if fd.IsNew && untrackedSet[path] {
			fd.Untracked = true
		}
		if fd.Binary {
			cs.BinaryFiles = append(cs.BinaryFiles, path)
		}
		if !validRepoPath(path) {
			cs.Skipped = append(cs.Skipped, path+" (path outside repo, skipped for safety)")
			continue
		}
		if fd.Deleted && len(fd.AddedLines) == 0 {
			cs.DeletedFiles = append(cs.DeletedFiles, path)
		}
		if !fd.Deleted {
			content, err := readRepoFileBounded(dir, path, maxChangeFileBytes)
			switch {
			case err == nil:
				fd.Content = content
			case errors.Is(err, errSymlink):
				cs.Skipped = append(cs.Skipped, path+" (symlink, skipped for safety)")
				continue
			case errors.Is(err, errTooLarge):
				cs.Skipped = append(cs.Skipped, path+" (file too large, skipped)")
				continue
			case errors.Is(err, errPathEscape), errors.Is(err, errNotRegular):
				cs.Skipped = append(cs.Skipped, path+" (unreadable path, skipped for safety)")
				continue
			case os.IsNotExist(err):
				// Diff without a matching checkout file: review
				// the added lines with no full content.
			default:
				// Other read errors: proceed with empty content,
				// matching the pre-hardening behaviour.
			}
		}
		if !cfg.Included(path) {
			cs.Skipped = append(cs.Skipped, path+" (config exclude)")
			continue
		}
		if reason := skipReason(fd); reason != "" {
			cs.Skipped = append(cs.Skipped, path+" ("+reason+")")
			continue
		}
		cs.Files = append(cs.Files, fd)
		cs.TotalAdded += len(fd.AddedLines)
		if fd.Untracked {
			cs.UntrackedFiles = append(cs.UntrackedFiles, path)
		}
		if SensitivePath(path) {
			sensitive = true
		}
	}
	// Untracked binaries surface too: they were pulled into
	// the review and named by the binary check.
	for _, p := range cs.BinaryFiles {
		if untrackedSet[p] {
			cs.UntrackedFiles = append(cs.UntrackedFiles, p)
		}
	}
	cs.Tier = RiskTierFor(cs.TotalAdded, len(cs.Files), sensitive)
	cs.Tier = EscalateTierForGuardRemoval(cs.Tier, cs.Files)
	return cs
}

// RiskTierFor classifies a change set (Cloudflare Trivial/Lite/Full).
func RiskTierFor(addedLines, files int, sensitive bool) RiskTier {
	if sensitive {
		return TierFull
	}
	if addedLines <= 10 && files <= 20 {
		return TierTrivial
	}
	if addedLines <= 100 && files <= 20 {
		return TierLite
	}
	return TierFull
}

var (
	guardCondRe  = regexp.MustCompile(`^\s*(if|else\s+if|switch|case|when|guard|elif)\b`)
	guardExitRe  = regexp.MustCompile(`^\s*(return|continue|break|panic|throw|raise)\b`)
	guardBraceRe = regexp.MustCompile(`^\s*[{}]\s*$`)
)

// removesGuard reports whether a file diff deletes a conditional
// guard: a removed conditional line, or a removed early exit
// grouped with a removed conditional/brace (the body of a
// deleted `if ... { return ... }`). Removing a guard is a
// semantic change out of proportion to its line count — a
// 3-line deletion can introduce a divide-by-zero — so it must
// not ride the trivial tier (kit Test 7, 5 Dec 2026).
func removesGuard(fd FileDiff) bool {
	for i, rl := range fd.RemovedLines {
		if guardCondRe.MatchString(rl.Text) {
			return true
		}
		if guardExitRe.MatchString(rl.Text) {
			for j, other := range fd.RemovedLines {
				if i == j {
					continue
				}
				d := rl.Line - other.Line
				if d < 0 {
					d = -d
				}
				if d <= 3 && (guardCondRe.MatchString(other.Text) || guardBraceRe.MatchString(other.Text)) {
					return true
				}
			}
		}
	}
	return false
}

// EscalateTierForGuardRemoval raises a trivial tier to lite
// when any file removes a conditional guard, so the model
// semantic pass and fuller context retrieval run on it.
func EscalateTierForGuardRemoval(tier RiskTier, files []FileDiff) RiskTier {
	if tier != TierTrivial {
		return tier
	}
	for _, fd := range files {
		if removesGuard(fd) {
			return TierLite
		}
	}
	return tier
}
