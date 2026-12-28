package review

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// Fix verification (Phase 3): a suggested fix is only presented
// as a one-click fix after it survives verification — apply the
// patch to a temp copy, check the file still parses (and vets,
// for Go), and run the affected tests in a container matching
// the repo fingerprint.
//
// Outcomes are three-way:
//   - verified:    parse/build + tests passed → FixVerified.
//   - failed:      parse/build/tests failed → suggestion removed,
//     finding marked "fix unverified: <reason>".
//   - unavailable: verification could not run (no Docker, no
//     toolchain) → suggestion kept, marked unverified with the
//     reason. Infrastructure absence is not a fix failure.
//
// Results are cached in .localci/fixcache keyed by finding ID +
// file content hash + suggestion hash.

// FixTestRunner runs a test command in a directory and returns
// its exit code and combined output. Injectable for tests
// (fake-docker); the default runs via the container machinery.
type FixTestRunner func(ctx context.Context, dir string, command []string) (int, string, error)

// FixVerifyOptions tunes verification.
type FixVerifyOptions struct {
	// Runner overrides the container test runner (tests).
	Runner FixTestRunner
	// SkipTests skips the container test stage (parse/vet only).
	SkipTests bool
	// Image overrides the container image for test runs.
	Image string
}

// fixCacheEntry is one cached verification outcome.
type fixCacheEntry struct {
	Outcome string `json:"outcome"` // verified | failed | unavailable
	Note    string `json:"note"`
}

// repoTreeHash identifies the repo's working-tree state: the
// `git stash create` tree when available (tracked modifications
// included), else HEAD, else a hash of tracked file contents.
func repoTreeHash(dir string) string {
	if out, err := gitRun(dir, "stash", "create"); err == nil {
		if h := strings.TrimSpace(string(out)); h != "" {
			return h
		}
	}
	if h := HeadSHA(dir); h != "" {
		// Clean tree at HEAD: HEAD identifies it. Untracked
		// files that tests might read are folded in below.
		var b strings.Builder
		b.WriteString(h)
		if out, err := gitRun(dir, "ls-files", "--others", "--exclude-standard", "-z"); err == nil {
			for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
				if p == "" {
					continue
				}
				if c, rerr := readRepoFileBounded(dir, filepath.ToSlash(p), 1<<20); rerr == nil {
					b.WriteString("|" + p + ":" + contentHash(c))
				}
			}
		}
		return contentHash(b.String())
	}
	// Non-git fallback: hash file contents (bounded walk).
	var parts []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil || strings.HasPrefix(filepath.ToSlash(rel), ".localci/") {
			return nil
		}
		if c, rerr := readRepoFileBounded(dir, filepath.ToSlash(rel), 1<<20); rerr == nil {
			parts = append(parts, filepath.ToSlash(rel)+":"+contentHash(c))
		}
		return nil
	})
	sort.Strings(parts)
	return contentHash(strings.Join(parts, "|"))
}

func fixCacheKey(f Finding, content, treeHash string, opts FixVerifyOptions) string {
	optsSig := fmt.Sprintf("skipTests=%v,image=%s,customRunner=%v", opts.SkipTests, opts.Image, opts.Runner != nil)
	h := sha256.Sum256([]byte(strings.Join([]string{
		f.File, fmt.Sprint(f.Line), fmt.Sprint(f.EndLine), f.Category,
		contentHash(content), contentHash(f.Suggestion), f.EvidenceHash(),
		treeHash, optsSig,
	}, "|")))
	return hex.EncodeToString(h[:])
}

func fixCachePath(dir, key string) string {
	return filepath.Join(dir, ".localci", "fixcache", key+".json")
}

func loadFixCache(dir, key string) (fixCacheEntry, bool) {
	data, err := readBoundedFile(fixCachePath(dir, key), 64<<10, true)
	if err != nil {
		return fixCacheEntry{}, false
	}
	var e fixCacheEntry
	if json.Unmarshal(data, &e) != nil {
		return fixCacheEntry{}, false
	}
	return e, true
}

func saveFixCache(dir, key string, e fixCacheEntry) {
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	_ = writeRepoFileSafe(dir, ".localci/fixcache/"+key+".json", data, 0o644)
}

// patchedContent applies a finding's suggestion to file content:
// lines Line..EndLine (EndLine defaults to Line) are replaced by
// the suggestion text. ok=false when the evidence guard fails
// (current lines no longer match the finding's evidence).
func patchedContent(content string, f Finding) (string, bool) {
	sugg, ok := sanitizeSuggestion(f.Suggestion)
	if !ok {
		return "", false
	}
	lines := strings.Split(content, "\n")
	end := f.EndLine
	if end < f.Line {
		end = f.Line
	}
	if f.Line < 1 || end > len(lines) {
		return "", false
	}
	if normalizeCode(f.Evidence) == "" {
		return "", false
	}
	rangeText := strings.Join(lines[f.Line-1:end], "\n")
	if end > f.Line {
		// Multi-line replacement requires the evidence to be
		// a verbatim quote of the WHOLE Line..EndLine range
		// (whitespace-normalised, redacted form allowed). A
		// quote of one line inside a wider claimed range must
		// never authorise deleting the rest of the range.
		ev := normalizeCode(f.Evidence)
		if ev != normalizeCode(rangeText) && ev != normalizeCode(RedactSecrets(rangeText)) {
			return "", false
		}
	} else if !evidenceMatches(rangeText, f.Evidence) {
		return "", false
	}
	suggLines := strings.Split(sugg, "\n")
	out := append([]string{}, lines[:f.Line-1]...)
	out = append(out, suggLines...)
	out = append(out, lines[end:]...)
	return strings.Join(out, "\n"), true
}

// SuggestionEvidenceOK reports whether a finding's suggestion may
// be offered as a one-click fix against the given current file
// content (the --fix evidence guard, shared with PR posting).
func SuggestionEvidenceOK(f Finding, content string) bool {
	if f.Suggestion == "" || f.State != StateConfirmed {
		return false
	}
	_, ok := patchedContent(content, f)
	return ok
}

// parseCheck runs the cheap syntax check for a language: Go via
// go/parser; Python via python3 compile when available. Returns
// (checked, err): checked=false means no cheap parser exists.
// The python compile runs with a scrubbed env and a timeout.
func parseCheck(ctx context.Context, path, content string) (bool, error) {
	switch langOf(path) {
	case "go":
		fset := token.NewFileSet()
		_, err := parser.ParseFile(fset, path, content, parser.SkipObjectResolution)
		return true, err
	case "python":
		py, err := exec.LookPath("python3")
		if err != nil {
			return false, nil
		}
		cctx, cancel := context.WithTimeout(ctx, linterTimeout)
		defer cancel()
		cmd := exec.CommandContext(cctx, py, "-c", "import sys; compile(sys.stdin.read(), 'x.py', 'exec')")
		cmd.Stdin = strings.NewReader(content)
		cmd.Env = scrubbedEnv()
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.CombinedOutput()
		if err != nil {
			return true, fmt.Errorf("%s", firstLine(strings.TrimSpace(string(out))))
		}
		return true, nil
	}
	return false, nil
}

// importsLocalModule reports whether Go source imports the
// repo's own module (unresolvable in an isolated vet copy).
func importsLocalModule(data, modulePath string) bool {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", data, parser.ImportsOnly)
	if err != nil {
		return false
	}
	for _, imp := range f.Imports {
		p, uerr := strconv.Unquote(imp.Path.Value)
		if uerr != nil {
			continue
		}
		if p == modulePath || strings.HasPrefix(p, modulePath+"/") {
			return true
		}
	}
	return false
}

// goVetCheck runs `go vet` on a temp copy of the file's package
// when the package only imports the standard library (local-module
// imports would need the whole module; those are reported as
// unchecked rather than failing spuriously).
func goVetCheck(ctx context.Context, dir, path, patched string) (checked bool, err error) {
	if langOf(path) != "go" || !validRepoPath(path) {
		return false, nil
	}
	goBin, lerr := exec.LookPath("go")
	if lerr != nil {
		return false, nil
	}
	modulePath := ""
	if data, rerr := readRepoFileBounded(dir, "go.mod", 1<<20); rerr == nil {
		for _, line := range strings.Split(data, "\n") {
			if strings.HasPrefix(line, "module ") {
				modulePath = strings.TrimSpace(strings.TrimPrefix(line, "module "))
			}
		}
	}
	pkgDir := filepath.Dir(path)
	pkgAbs, jerr := safeJoin(dir, filepath.ToSlash(pkgDir))
	if jerr != nil {
		return false, nil
	}
	entries, rerr := os.ReadDir(pkgAbs)
	if rerr != nil {
		return false, nil
	}
	tmp, terr := os.MkdirTemp("", "localci-vet-*")
	if terr != nil {
		return false, nil
	}
	defer os.RemoveAll(tmp)
	// Copy the package's Go files, patched one substituted.
	// Symlinked package files are skipped, never followed.
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(name, ".go") {
			continue
		}
		rel := name
		if pkgDir != "." {
			rel = filepath.ToSlash(pkgDir) + "/" + name
		}
		var data string
		if rel == path {
			data = patched
		} else {
			data, rerr = readRepoFileBounded(dir, rel, maxChangeFileBytes)
			if rerr != nil {
				continue
			}
		}
		// Bail out (unchecked) on local-module imports: the
		// isolated vet copy cannot resolve them. Check parsed
		// import paths, not substrings (a string literal that
		// happens to start with the module path is not an import).
		if modulePath != "" && importsLocalModule(data, modulePath) {
			return false, nil
		}
		if werr := writeRepoFileSafe(tmp, name, []byte(data), 0o644); werr != nil {
			return false, nil
		}
	}
	_ = writeRepoFileSafe(tmp, "go.mod", []byte("module localci-vet-check\n\ngo 1.23\n"), 0o644)
	cctx, cancel := context.WithTimeout(ctx, vetTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, goBin, "vet", "./...")
	cmd.Dir = tmp
	cmd.Env = goToolEnv()
	cmd.WaitDelay = 2 * time.Second
	out, verr := cmd.CombinedOutput()
	if verr != nil {
		return true, fmt.Errorf("%s", strings.Join(vetDiagnostics(string(out)), "; "))
	}
	return true, nil
}

// vetDiagnostics extracts the sorted set of vet diagnostics from
// command output. Vet analyzers run in parallel, so output order
// varies between runs; the baseline comparison must compare sets,
// not first lines. Diagnostics are normalised to
// "file.go:line:col: message" so temp-dir paths never leak in.
var vetDiagRe = regexp.MustCompile(`([A-Za-z0-9_.-]+\.go:\d+:\d+:.*)`)

func vetDiagnostics(out string) []string {
	seen := map[string]bool{}
	var diags []string
	for _, line := range strings.Split(out, "\n") {
		m := vetDiagRe.FindString(strings.TrimSpace(line))
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		diags = append(diags, m)
	}
	sort.Strings(diags)
	if len(diags) == 0 {
		if fl := firstLine(strings.TrimSpace(out)); fl != "" {
			diags = []string{fl}
		}
	}
	return diags
}

// vetSubset reports whether every diagnostic in patched already
// existed in baseline (both errors carry "; "-joined sorted
// diagnostic sets from vetDiagnostics). A patch that fixes a
// pre-existing diagnostic passes; one that introduces a new
// diagnostic fails.
func vetSubset(patched, baseline error) bool {
	if patched == nil {
		return true
	}
	if baseline == nil {
		return false
	}
	base := map[string]bool{}
	for _, d := range strings.Split(baseline.Error(), "; ") {
		base[d] = true
	}
	for _, d := range strings.Split(patched.Error(), "; ") {
		if !base[d] {
			return false
		}
	}
	return true
}

// testCommandFor returns the affected-test command for a file, or
// nil when no test command is known.
func testCommandFor(path string, ix *Index) []string {
	switch langOf(path) {
	case "go":
		dir := filepath.Dir(path)
		if dir == "." {
			return []string{"go", "test", "."}
		}
		return []string{"go", "test", "./" + dir + "/..."}
	case "python":
		if ix != nil {
			if tf := ix.TestFileFor(path); tf != "" {
				return []string{"python3", "-m", "pytest", tf, "-q"}
			}
		}
		return nil
	case "js", "ts":
		if ix != nil {
			if tf := ix.TestFileFor(path); tf != "" {
				return []string{"npm", "test", "--", tf}
			}
		}
		return nil
	}
	return nil
}

// defaultFixTestRunner runs the test command in a container
// matching the repo fingerprint.
func defaultFixTestRunner(image string) FixTestRunner {
	return func(ctx context.Context, dir string, command []string) (int, string, error) {
		fp, _ := fingerprint.Capture(dir)
		var out strings.Builder
		// Hardened: the temp tree is PR-head code and the
		// suggestion is model output — no network, no
		// capabilities, entrypoint overridden, and the head
		// Dockerfile never chooses the image (an explicit
		// operator Image still wins).
		code, err := container.RunContext(ctx, container.Options{
			Image: image, Dir: dir, Fingerprint: fp, Command: command,
			Hardened: true, IgnoreDockerfileImage: true,
			Timeout: 10 * time.Minute,
		}, &out, &out)
		return code, out.String(), err
	}
}

// materialiseTempRepo creates a temp copy of the repo's
// *working tree* (what the user actually has, not HEAD) with
// the patched file applied. Prefers a git worktree of the
// `git stash create` tree (tracked modifications included) plus
// an untracked-file overlay; falls back to a bounded tree copy.
func materialiseTempRepo(dir, path, patched string) (string, func(), error) {
	if !validRepoPath(path) {
		return "", nil, fmt.Errorf("path %q is outside the repository", path)
	}
	tmp, err := os.MkdirTemp("", "localci-fix-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		_, _ = gitRun(dir, "worktree", "remove", "--force", tmp)
		_ = os.RemoveAll(tmp)
	}
	treeRef := "HEAD"
	if out, serr := gitRun(dir, "stash", "create"); serr == nil {
		if h := strings.TrimSpace(string(out)); h != "" {
			treeRef = h
		}
	}
	if _, werr := gitRun(dir, "worktree", "add", "--detach", tmp, treeRef); werr == nil {
		// Overlay untracked working-tree files (stash create
		// covers tracked modifications and deletions only).
		if out, lerr := gitRun(dir, "ls-files", "--others", "--exclude-standard", "-z"); lerr == nil {
			for _, p := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
				if p == "" || !validRepoPath(filepath.ToSlash(p)) {
					continue
				}
				if c, rerr := readRepoFileBounded(dir, filepath.ToSlash(p), 2<<20); rerr == nil {
					_ = writeRepoFileSafe(tmp, filepath.ToSlash(p), []byte(c), 0o644)
				}
			}
		}
		if werr := writeRepoFileSafe(tmp, path, []byte(patched), 0o644); werr != nil {
			cleanup()
			return "", nil, werr
		}
		return tmp, cleanup, nil
	}
	// Fallback: copy the tree (bounded, skips .git/.localci and
	// symlinks — a symlinked file's target is never copied).
	count := 0
	werr := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil || rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == ".localci" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			_, derr := ensureSafeDir(tmp, rel)
			return derr
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		count++
		if count > 5000 {
			return nil
		}
		content, rerr := readRepoFileBounded(dir, rel, 2<<20)
		if rerr != nil {
			return nil
		}
		return writeRepoFileSafe(tmp, rel, []byte(content), 0o644)
	})
	if werr != nil {
		cleanup()
		return "", nil, werr
	}
	if werr := writeRepoFileSafe(tmp, path, []byte(patched), 0o644); werr != nil {
		cleanup()
		return "", nil, werr
	}
	return tmp, cleanup, nil
}

// VerifyFixes runs fix verification over a result's findings in
// place. dir is the repo root; contents supplies current file
// contents (falls back to disk reads). Findings without
// suggestions are untouched.
func VerifyFixes(ctx context.Context, dir string, ix *Index, res *Result, opts FixVerifyOptions) {
	runner := opts.Runner
	if runner == nil {
		runner = defaultFixTestRunner(opts.Image)
	}
	// Deterministic order for stable behaviour.
	idxs := make([]int, 0, len(res.Findings))
	for i, f := range res.Findings {
		if f.State == StateConfirmed && f.Suggestion != "" {
			idxs = append(idxs, i)
		}
	}
	sort.Ints(idxs)
	treeHash := repoTreeHash(dir)
	for _, i := range idxs {
		f := &res.Findings[i]
		content, ok := readRepoFile(dir, ix, f.File)
		if !ok {
			f.FixNote = "fix unverified (file content unavailable)"
			continue
		}
		key := fixCacheKey(*f, content, treeHash, opts)
		if entry, hit := loadFixCache(dir, key); hit && entry.Outcome != "unavailable" {
			applyFixOutcome(f, entry)
			continue
		}
		entry := verifyOneFix(ctx, dir, ix, *f, content, runner, opts)
		// "unavailable" is never cached: infrastructure that
		// appears later must get a fresh chance to verify.
		if entry.Outcome != "unavailable" {
			saveFixCache(dir, key, entry)
		}
		applyFixOutcome(f, entry)
	}
}

func applyFixOutcome(f *Finding, e fixCacheEntry) {
	switch e.Outcome {
	case "verified":
		f.FixVerified = true
		f.FixNote = e.Note
		f.SuggestionReady = true
	case "syntax-checked":
		// Parse-only success is not build/test verification:
		// the suggestion stays evidence-ready for one-click on
		// non-sensitive paths, but is not "verified".
		f.FixVerified = false
		f.FixNote = e.Note
		if SensitivePath(f.File) {
			f.SuggestionReady = false
			f.FixNote = e.Note + "; one-click fix withheld for sensitive path"
		}
	case "failed":
		f.Suggestion = ""
		f.SuggestionReady = false
		f.FixVerified = false
		f.FixNote = e.Note
	default: // unavailable
		f.FixVerified = false
		f.FixNote = e.Note
		if SensitivePath(f.File) {
			// One-click fixes on sensitive paths require a
			// verified outcome; unavailable verification
			// withholds the suggestion block.
			f.SuggestionReady = false
			f.FixNote = e.Note + "; one-click fix withheld for sensitive path"
		}
	}
}

func readRepoFile(dir string, ix *Index, path string) (string, bool) {
	if ix != nil {
		if c, ok := ix.Content(path); ok {
			return c, true
		}
	}
	content, err := readRepoFileBounded(dir, path, maxChangeFileBytes)
	if err != nil {
		return "", false
	}
	return content, true
}

func verifyOneFix(ctx context.Context, dir string, ix *Index, f Finding, content string, runner FixTestRunner, opts FixVerifyOptions) fixCacheEntry {
	patched, ok := patchedContent(content, f)
	if !ok {
		return fixCacheEntry{Outcome: "failed", Note: "fix unverified: evidence no longer matches current file content"}
	}
	// Stage 1: parse.
	checked, perr := parseCheck(ctx, f.File, patched)
	if checked && perr != nil {
		return fixCacheEntry{Outcome: "failed", Note: "fix unverified: patched file does not parse: " + perr.Error()}
	}
	// Stage 2: go vet (Go only, stdlib-only packages), with a
	// pre-patch baseline: only NEW vet failures downgrade the
	// fix; a package that already failed vet is not the fix's
	// fault.
	vetChecked, verr := goVetCheck(ctx, dir, f.File, patched)
	if vetChecked && verr != nil {
		_, baseErr := goVetCheck(ctx, dir, f.File, content)
		if !vetSubset(verr, baseErr) {
			return fixCacheEntry{Outcome: "failed", Note: "fix unverified: go vet failed: " + verr.Error()}
		}
		verr = nil // every diagnostic pre-existed; none introduced by the patch
	}
	// Stage 3: affected tests in a container.
	if opts.SkipTests {
		if vetChecked {
			return fixCacheEntry{Outcome: "verified", Note: "fix verified (build)"}
		}
		if checked {
			return fixCacheEntry{Outcome: "syntax-checked", Note: "fix syntax-checked (parse only; build/tests not run)"}
		}
		return fixCacheEntry{Outcome: "unavailable", Note: "fix unverified (no parse/build check available for this language)"}
	}
	cmd := testCommandFor(f.File, ix)
	if cmd == nil {
		if vetChecked {
			return fixCacheEntry{Outcome: "verified", Note: "fix verified (build)"}
		}
		if checked {
			return fixCacheEntry{Outcome: "syntax-checked", Note: "fix syntax-checked (parse only; no affected-test command known)"}
		}
		return fixCacheEntry{Outcome: "unavailable", Note: "fix unverified (no affected-test command known)"}
	}
	tmp, cleanup, err := materialiseTempRepo(dir, f.File, patched)
	if err != nil {
		return fixCacheEntry{Outcome: "unavailable", Note: "fix unverified (could not materialise temp repo: " + err.Error() + ")"}
	}
	defer cleanup()
	code, out, rerr := runner(ctx, tmp, cmd)
	if rerr != nil {
		return fixCacheEntry{Outcome: "unavailable", Note: "fix unverified (test runner unavailable: " + firstLine(rerr.Error()) + ")"}
	}
	if code != 0 {
		return fixCacheEntry{Outcome: "failed", Note: "fix unverified: affected tests failed: " + firstLine(strings.TrimSpace(out))}
	}
	return fixCacheEntry{Outcome: "verified", Note: "fix verified (build+tests)"}
}

// ApplyVerifiedFixes applies only fixes that passed verification
// (the --fix --verify path).
func ApplyVerifiedFixes(dir string, res Result) (applied, skipped []string, err error) {
	filtered := Result{}
	for _, f := range res.Findings {
		if f.FixVerified && f.Suggestion != "" {
			filtered.Findings = append(filtered.Findings, f)
		} else if f.Suggestion != "" || f.FixNote != "" {
			skipped = append(skipped, f.ID)
		}
	}
	applied, applySkipped, err := ApplyFixes(dir, filtered)
	skipped = append(skipped, applySkipped...)
	sort.Strings(applied)
	sort.Strings(skipped)
	return applied, skipped, err
}
