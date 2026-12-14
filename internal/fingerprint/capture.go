package fingerprint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/workflow"
)

// Known lockfiles, by base name. Values are hashed, never read for content.
var lockfileNames = map[string]bool{
	"go.sum":            true,
	"package-lock.json": true,
	"yarn.lock":         true,
	"pnpm-lock.yaml":    true,
	"poetry.lock":       true,
	"Pipfile.lock":      true,
	"Cargo.lock":        true,
	"Gemfile.lock":      true,
	"composer.lock":     true,
}

// skipDirs are never walked when looking for lockfiles.
var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".localci":     true,
}

// CaptureOptions tunes what Capture records.
type CaptureOptions struct {
	// IncludeValues names env vars whose values may be recorded
	// (e.g. NODE_ENV, TZ). Names only by default; this is an
	// explicit opt-in list, never a wildcard.
	IncludeValues []string `json:"-"`
}

// Capture takes a fingerprint of dir (usually the repo root).
// It never records env var values, file contents, or secrets.
func Capture(dir string) (*Fingerprint, error) {
	return CaptureWithOptions(dir, CaptureOptions{})
}

// CaptureWithOptions is Capture with explicit options.
func CaptureWithOptions(dir string, opts CaptureOptions) (*Fingerprint, error) {
	if dir == "" {
		dir = "."
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("cannot fingerprint %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("cannot fingerprint %s: not a directory", dir)
	}

	le, execs, syms := gitFacts(abs)
	fp := &Fingerprint{
		FormatVersion:    CurrentFormatVersion,
		Present:          allPresent(),
		CapturedAt:       time.Now().UTC(),
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Timezone:         resolveTimezone(),
		Locale:           locale(),
		Runtimes:         runtimes(),
		EnvNames:         envNames(),
		Lockfiles:        lockfiles(abs),
		GitCommit:        gitCommit(abs),
		CaseSensitive:    caseSensitive(abs),
		CPUCount:         runtime.NumCPU(),
		MemoryMB:         totalMemoryMB(),
		RunnerImage:      runnerImage(),
		OSRelease:        osRelease(),
		Services:         servicesFromWorkflows(abs),
		ContainerImage:   dockerfileBase(abs),
		LineEndings:      le,
		ExecutableFiles:  execs,
		Symlinks:         syms,
		LockfilePackages: lockfilePackages(abs),
		Tools:            tools(),
	}
	if len(opts.IncludeValues) > 0 {
		fp.EnvValues = map[string]string{}
		for _, name := range opts.IncludeValues {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if v, ok := os.LookupEnv(name); ok {
				fp.EnvValues[name] = v
			}
		}
		if len(fp.EnvValues) == 0 {
			fp.EnvValues = nil
		}
	}
	return fp, nil
}

// runnerImage reads the CI runner image from the environment.
// GitHub-hosted runners set ImageOS (e.g. "ubuntu24") and
// ImageVersion (e.g. "20251123.1"). Empty on a laptop or on
// self-hosted runners that don't set these vars.
func runnerImage() string {
	imageOS := os.Getenv("ImageOS")
	if imageOS == "" {
		return ""
	}
	if v := os.Getenv("ImageVersion"); v != "" {
		return imageOS + "/" + v
	}
	return imageOS
}

// resolveTimezone determines the real local zone name, never
// "Local" (Go's placeholder when it cannot name the zone —
// replaying TZ=Local would silently mean "whatever the
// container defaults to", a different environment). Resolution
// order: the TZ environment variable, the /etc/localtime
// symlink target, /etc/timezone, Go's named local zone, and
// finally a fixed UTC-offset name derived from the current
// offset (e.g. "UTC+05:30").
func resolveTimezone() string {
	if tz := strings.TrimSpace(os.Getenv("TZ")); tz != "" {
		tz = strings.TrimPrefix(tz, ":")
		if tz != "" && tz != "Local" {
			if _, err := time.LoadLocation(tz); err == nil {
				return tz
			}
			if isUTCOffsetName(tz) {
				return tz
			}
		}
	}
	if link, err := os.Readlink("/etc/localtime"); err == nil {
		if zone := zoneFromZoneinfoPath(link); zone != "" {
			if _, err := time.LoadLocation(zone); err == nil {
				return zone
			}
		}
	}
	if data, err := os.ReadFile("/etc/timezone"); err == nil {
		zone := strings.TrimSpace(string(data))
		if zone != "" {
			if _, err := time.LoadLocation(zone); err == nil {
				return zone
			}
		}
	}
	if name := time.Now().Location().String(); name != "" && name != "Local" {
		return name
	}
	_, offset := time.Now().Zone()
	return formatUTCOffset(offset)
}

// zoneFromZoneinfoPath extracts the zone name from a zoneinfo
// path such as "/usr/share/zoneinfo/Asia/Kolkata" (the usual
// /etc/localtime symlink target). Empty when the path does not
// look like a zoneinfo path.
func zoneFromZoneinfoPath(p string) string {
	p = filepath.ToSlash(p)
	const marker = "/zoneinfo/"
	i := strings.LastIndex(p, marker)
	if i < 0 {
		return ""
	}
	zone := p[i+len(marker):]
	if zone == "" || strings.Contains(zone, "..") {
		return ""
	}
	return zone
}

// isUTCOffsetName reports whether s is a fixed-offset zone name
// such as "UTC+05:30" or "GMT-4".
func isUTCOffsetName(s string) bool {
	for _, prefix := range []string{"UTC", "GMT"} {
		if !strings.HasPrefix(s, prefix) {
			continue
		}
		rest := s[len(prefix):]
		if rest == "" {
			return true
		}
		if rest[0] != '+' && rest[0] != '-' {
			return false
		}
		digits := strings.Replace(rest[1:], ":", "", 1)
		if digits == "" {
			return false
		}
		for _, r := range digits {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// formatUTCOffset renders a zone offset in seconds as a fixed
// zone name: 19800 -> "UTC+05:30", 0 -> "UTC".
func formatUTCOffset(offsetSec int) string {
	if offsetSec == 0 {
		return "UTC"
	}
	sign := "+"
	abs := offsetSec
	if abs < 0 {
		sign = "-"
		abs = -abs
	}
	return "UTC" + sign + pad2(abs/3600) + ":" + pad2((abs%3600)/60)
}

func pad2(n int) string {
	if n < 10 {
		return "0" + strconv.Itoa(n)
	}
	return strconv.Itoa(n)
}

func locale() string {
	for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE"} {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

func runtimes() map[string]string {
	out := map[string]string{}
	// Go comes from the `go` binary on PATH, never from this
	// binary's own toolchain: the fingerprint describes the
	// environment a job runs in, and localci may be built with
	// a different Go than the one on PATH. Absent on PATH, go
	// is omitted.
	if v := commandVersion("go", "version"); v != "" {
		if ver := parseGoVersion(v); ver != "" {
			out["go"] = ver
		}
	}
	if v := commandVersion("node", "--version"); v != "" {
		out["node"] = strings.TrimPrefix(v, "v")
	}
	// Prefer python3, fall back to python.
	if v := commandVersion("python3", "--version"); v != "" {
		out["python"] = strings.TrimPrefix(v, "Python ")
	} else if v := commandVersion("python", "--version"); v != "" {
		out["python"] = strings.TrimPrefix(v, "Python ")
	}
	// rustc --version prints "rustc 1.83.0 (.....)".
	if v := commandVersion("rustc", "--version"); v != "" {
		if ver := versionWord(v, "rustc"); ver != "" {
			out["rust"] = ver
		}
	}
	// java -version prints to stderr: openjdk version "17.0.9" ...
	if v := commandVersion("java", "-version"); v != "" {
		if ver := quotedVersion(v); ver != "" {
			out["java"] = ver
		}
	}
	// ruby --version prints "ruby 3.3.0p0 (.....) ...".
	if v := commandVersion("ruby", "--version"); v != "" {
		if ver := parseRubyVersion(v); ver != "" {
			out["ruby"] = ver
		}
	}
	// dotnet --version prints "8.0.100".
	if v := commandVersion("dotnet", "--version"); v != "" {
		out["dotnet"] = v
	}
	// bun --version prints just the version, e.g. "1.2.19".
	if v := commandVersion("bun", "--version"); v != "" {
		out["bun"] = strings.TrimPrefix(v, "v")
	}
	// deno --version prints "deno 2.1.4 (stable, ...)".
	if v := commandVersion("deno", "--version"); v != "" {
		if ver := versionWord(v, "deno"); ver != "" {
			out["deno"] = ver
		}
	}
	return out
}

// tools records versions of common CI tools that are on PATH.
// Scoped to a short allowlist — a full package inventory is
// deliberately not done (too big, too noisy).
func tools() map[string]string {
	out := map[string]string{}
	if v := commandVersion("git", "--version"); v != "" {
		if ver := parseGitVersion(v); ver != "" {
			out["git"] = ver
		}
	}
	if v := commandVersion("docker", "--version"); v != "" {
		// "Docker version 24.0.7, build ..." -> "24.0.7"
		if ver := versionWord(v, "version"); ver != "" {
			out["docker"] = strings.TrimSuffix(ver, ",")
		}
	}
	if v := commandVersion("make", "--version"); v != "" {
		// "GNU Make 4.3" -> "4.3"
		if ver := versionWord(v, "Make"); ver != "" {
			out["make"] = ver
		}
	}
	if v := commandVersion("gcc", "--version"); v != "" {
		if ver := parseGCCVersion(v); ver != "" {
			out["gcc"] = ver
		}
	}
	if v := commandVersion("curl", "--version"); v != "" {
		if ver := versionWord(v, "curl"); ver != "" {
			out["curl"] = ver
		}
	}
	return out
}

// versionWord returns the word after prefix in s, e.g.
// versionWord("rustc 1.83.0 (x)", "rustc") == "1.83.0".
func versionWord(s, prefix string) string {
	fields := strings.Fields(s)
	for i, f := range fields {
		if f == prefix && i+1 < len(fields) {
			return fields[i+1]
		}
	}
	return ""
}

// parseGoVersion parses `go version` output:
// "go version go1.23.0 linux/amd64" -> "1.23.0".
func parseGoVersion(s string) string {
	ver := versionWord(s, "version")
	ver = strings.TrimPrefix(ver, "go")
	return strings.TrimSpace(ver)
}

// parseGitVersion parses `git --version` output:
// "git version 2.43.0" -> "2.43.0" (the word after "version").
func parseGitVersion(s string) string {
	return versionWord(s, "version")
}

var gccVersionRe = regexp.MustCompile(`\d+\.\d+\.\d+`)

// parseGCCVersion parses `gcc --version` output: the last
// x.y.z in the line ("gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0"
// -> "13.2.0").
func parseGCCVersion(s string) string {
	matches := gccVersionRe.FindAllString(s, -1)
	if len(matches) == 0 {
		return ""
	}
	return matches[len(matches)-1]
}

var rubyPatchRe = regexp.MustCompile(`p\d+$`)

// parseRubyVersion parses `ruby --version` output:
// "ruby 3.3.0p53 (...)" -> "3.3.0" (patchlevel stripped).
func parseRubyVersion(s string) string {
	ver := versionWord(s, "ruby")
	return rubyPatchRe.ReplaceAllString(ver, "")
}

// quotedVersion returns the first double-quoted string in s, e.g.
// quotedVersion(`openjdk version "17.0.9" 2024-01-16`) == "17.0.9".
func quotedVersion(s string) string {
	start := strings.IndexByte(s, '"')
	if start < 0 {
		return ""
	}
	rest := s[start+1:]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// scrubbedEnv builds the minimal environment for capture probes
// and git calls: PATH/HOME/TMPDIR only (plus Windows system
// necessities). Version probes run arbitrary PATH binaries, so
// they must never inherit CI tokens or API keys.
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
	}
	return append(env, extra...)
}

// gitRun runs git with repo-config neutralisers, a scrubbed env
// and a 30s timeout.
func gitRun(dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	full := append([]string{"-C", dir,
		"-c", "core.fsmonitor=", "-c", "core.pager=cat",
		"-c", "core.quotepath=false",
		"-c", "credential.helper="}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = scrubbedEnv("GIT_TERMINAL_PROMPT=0")
	cmd.WaitDelay = 2 * time.Second
	return cmd.Output()
}

var versionTokenRe = regexp.MustCompile(`\bv?\d+\.\d+(?:\.\d+)?\b`)

// pickVersionLine chooses the line to parse a version from:
// the first of the first three lines containing a
// version-looking token (some tools print a banner first).
// When no line looks like a version, a successful command
// falls back to its first non-empty line (sw_vers, sysctl);
// a failed command with no version-looking output yields "".
func pickVersionLine(out string, runErr error) string {
	lines := strings.Split(out, "\n")
	limit := len(lines)
	if limit > 3 {
		limit = 3
	}
	for i := 0; i < limit; i++ {
		if line := strings.TrimSpace(lines[i]); versionTokenRe.MatchString(line) {
			return line
		}
	}
	if runErr != nil {
		return ""
	}
	for _, l := range lines {
		if line := strings.TrimSpace(l); line != "" {
			return line
		}
	}
	return ""
}

// commandVersion runs name with args and returns the
// version-bearing line of combined output (stdout + stderr),
// trimmed. Several runtimes report their version on stderr
// (java, old python), so stdout alone is not enough. A
// command that exits non-zero but prints a version is still
// recorded (some tools do exactly that). Empty string when
// the command is missing or prints nothing version-like — a
// missing runtime is not an error. Probes run with a scrubbed
// env and a 5s timeout.
func commandVersion(name string, args ...string) string {
	path, err := exec.LookPath(name)
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = scrubbedEnv()
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	return pickVersionLine(string(out), err)
}

// osRelease returns the OS distribution release, e.g. "ubuntu 24.04".
// Linux reads /etc/os-release (ID + VERSION_ID); macOS uses sw_vers.
// Empty when it cannot be determined.
func osRelease() string {
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile("/etc/os-release")
		if err != nil {
			return ""
		}
		var id, ver string
		for _, line := range strings.Split(string(data), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			v = strings.Trim(v, `"`)
			switch k {
			case "ID":
				id = v
			case "VERSION_ID":
				ver = v
			}
		}
		if id == "" {
			return ""
		}
		if ver != "" {
			return id + " " + ver
		}
		return id
	case "darwin":
		name := commandVersion("sw_vers", "-productName")
		ver := commandVersion("sw_vers", "-productVersion")
		if name == "" {
			return ""
		}
		return strings.ToLower(name) + " " + ver
	default:
		return ""
	}
}

// servicesFromWorkflows reads the repo's .github/workflows services:
// blocks and returns service name -> image, e.g. postgres ->
// "postgres:16". It records what the workflow asks for, not a live
// probe — a stopped local database has no version to report.
func servicesFromWorkflows(root string) map[string]string {
	usage, err := workflow.ParseDir(filepath.Join(root, ".github", "workflows"))
	if err != nil || !usage.HasWorkflows() {
		return nil
	}
	if len(usage.ServiceImages) == 0 {
		return nil
	}
	return usage.ServiceImages
}

// DockerfileBase returns the base image from dir's Dockerfile
// (the last FROM line — the final stage is the image that
// ships), e.g. "node:20-alpine". Empty when there is no
// Dockerfile. Used by `localci run` for image selection.
func DockerfileBase(dir string) string {
	img, _ := DockerfileBaseWithNote(dir)
	return img
}

// DockerfileBaseWithNote is DockerfileBase plus a note when a
// FROM line was skipped because its ${ARG} had no declared
// default, so callers can tell the user why no image (or an
// earlier stage's image) was picked.
func DockerfileBaseWithNote(dir string) (string, string) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", ""
	}
	return dockerfileBaseWithNote(abs)
}

func dockerfileBase(root string) string {
	img, _ := dockerfileBaseWithNote(root)
	return img
}

// dockerfileBaseWithNote parses Dockerfile (or lowercase
// dockerfile): whitespace-split FROM lines (tabs included),
// the last resolvable FROM wins, ${ARG} references resolve
// from ARG defaults declared in the file, and a FROM whose
// ARG has no default is skipped with a note.
func dockerfileBaseWithNote(root string) (string, string) {
	var data []byte
	for _, name := range []string{"Dockerfile", "dockerfile"} {
		dfPath := filepath.Join(root, name)
		info, err := os.Lstat(dfPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		fh, err := os.Open(dfPath)
		if err != nil {
			continue
		}
		data, err = io.ReadAll(io.LimitReader(fh, 1<<20))
		_ = fh.Close()
		if err != nil {
			return "", ""
		}
		break
	}
	if data == nil {
		return "", ""
	}
	args := map[string]string{}
	base := ""
	note := ""
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "ARG":
			for _, f := range fields[1:] {
				if k, v, ok := strings.Cut(f, "="); ok {
					args[k] = v
				}
			}
		case "FROM":
			img := ""
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "--") {
					continue // --platform=... and friends
				}
				img = f
				break
			}
			if img == "" {
				continue
			}
			resolved, unresolved := substituteDockerArgs(img, args)
			if unresolved != "" {
				note = fmt.Sprintf("Dockerfile FROM %s skipped: build arg %s has no declared default", img, unresolved)
				continue
			}
			base = resolved // last FROM wins
		}
	}
	return base, note
}

var dockerArgRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(?::-|-)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// substituteDockerArgs expands $ARG / ${ARG} / ${ARG:-default}
// in a FROM image using declared ARG defaults. It returns the
// unresolved arg name when one has no value.
func substituteDockerArgs(img string, args map[string]string) (string, string) {
	unresolved := ""
	out := dockerArgRe.ReplaceAllStringFunc(img, func(m string) string {
		sub := dockerArgRe.FindStringSubmatch(m)
		name := sub[1]
		if name == "" {
			name = sub[3]
		}
		if v, ok := args[name]; ok {
			return v
		}
		if sub[2] != "" {
			return sub[2]
		}
		unresolved = name
		return m
	})
	if unresolved != "" {
		return "", unresolved
	}
	return out, ""
}

// gitFacts samples tracked files for line endings and counts
// executable files and symlinks. It returns ("", 0, 0) when the
// directory is not a git checkout or git is unavailable.
func gitFacts(dir string) (lineEndings string, execFiles, symlinks int) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", 0, 0
	}
	// -z: NUL-terminated entries with unquoted paths, so
	// unicode (and newline-bearing) filenames survive intact.
	out, err := gitRun(dir, "ls-files", "-s", "-z")
	if err != nil {
		return "", 0, 0
	}
	var files []string
	seenPaths := map[string]bool{}
	for _, line := range strings.Split(string(out), "\x00") {
		// Format: "<mode> <sha> <stage>\t<path>"
		tab := strings.IndexByte(line, '\t')
		if tab < 0 {
			continue
		}
		mode := strings.Fields(line[:tab])
		if len(mode) == 0 {
			continue
		}
		path := line[tab+1:]
		// Unmerged files appear once per stage; count each
		// path once.
		if seenPaths[path] {
			continue
		}
		seenPaths[path] = true
		switch mode[0] {
		case "120000":
			symlinks++
			continue // count symlinks, never sample through them
		case "100755":
			execFiles++
		}
		files = append(files, path)
	}
	if len(files) == 0 {
		return "", execFiles, symlinks
	}
	// Sample up to 100 files, first 8 KiB each, for line endings.
	var sawLF, sawCRLF bool
	checked := 0
	for _, f := range files {
		if checked >= 100 {
			break
		}
		// Skip likely-binary paths by extension.
		ext := strings.ToLower(filepath.Ext(f))
		switch ext {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
			".zip", ".gz", ".tar", ".xz", ".woff", ".woff2", ".ttf", ".otf", ".mp3", ".mp4":
			continue
		}
		// Bounded sample: regular files only, first 8 KiB.
		full := filepath.Join(dir, f)
		info, err := os.Lstat(full)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		fh, err := os.Open(full)
		if err != nil {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(fh, 8192))
		_ = fh.Close()
		if err != nil || len(data) == 0 {
			continue
		}
		if strings.IndexByte(string(data), 0) >= 0 {
			continue // binary content: does not count toward the sample
		}
		checked++
		if strings.Contains(string(data), "\r\n") {
			sawCRLF = true
		}
		if strings.Contains(string(data), "\n") {
			// A lone LF: strip CRLFs first, then look for \n.
			stripped := strings.ReplaceAll(string(data), "\r\n", "")
			if strings.Contains(stripped, "\n") {
				sawLF = true
			}
		}
		if sawLF && sawCRLF {
			break
		}
	}
	switch {
	case sawLF && sawCRLF:
		lineEndings = "mixed"
	case sawCRLF:
		lineEndings = "crlf"
	case sawLF:
		lineEndings = "lf"
	}
	return lineEndings, execFiles, symlinks
}

func envNames() []string {
	names := []string{}
	for _, kv := range os.Environ() {
		if i := strings.IndexByte(kv, '='); i >= 0 {
			names = append(names, kv[:i]) // name only, never the value
		}
	}
	sort.Strings(names)
	return names
}

func lockfiles(root string) map[string]string {
	out := map[string]string{}
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // unreadable subtree: skip, don't fail the capture
		}
		if d.IsDir() {
			if path != root && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !lockfileNames[d.Name()] {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil // never hash through a symlink
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		if h, err := sha256File(path); err == nil {
			out[filepath.ToSlash(rel)] = h
		}
		return nil
	})
	return out
}

// sha256File hashes a lockfile with CRLF normalised to LF:
// every known lockfile is text, and a checkout with
// core.autocrlf must not hash differently from an LF checkout
// of the same commit. Normalisation streams, holding a
// trailing CR across chunk boundaries.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 32*1024)
	pendingCR := false
	write := func(b []byte) {
		if len(b) > 0 {
			_, _ = h.Write(b)
		}
	}
	for {
		n, rerr := f.Read(buf)
		chunk := buf[:n]
		out := make([]byte, 0, n+1)
		for _, c := range chunk {
			if pendingCR {
				pendingCR = false
				if c == '\n' {
					out = append(out, '\n')
					continue
				}
				out = append(out, '\r')
			}
			if c == '\r' {
				pendingCR = true
				continue
			}
			out = append(out, c)
		}
		write(out)
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", rerr
		}
	}
	if pendingCR {
		write([]byte{'\r'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func gitCommit(dir string) string {
	if _, err := exec.LookPath("git"); err != nil {
		return ""
	}
	out, err := gitRun(dir, "rev-parse", "HEAD")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// caseSensitive reports whether dir's filesystem distinguishes
// case. It creates a temp file directly in dir, renames it to
// an upper-case name, and tries to stat the lower-case name.
// Nil (unknown) when the probe cannot run — diff skips the
// comparison rather than guessing. The temp file is always
// removed.
func caseSensitive(dir string) *bool {
	tmp, err := os.CreateTemp(dir, ".localci-case-*")
	if err != nil {
		return nil
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	upper := filepath.Join(dir, strings.ToUpper(filepath.Base(tmpName)))
	if err := os.Rename(tmpName, upper); err != nil {
		_ = os.Remove(tmpName)
		return nil
	}
	defer os.Remove(upper)
	lower := filepath.Join(dir, strings.ToLower(filepath.Base(upper)))
	_, err = os.Stat(lower)
	switch {
	case err == nil:
		return BoolPtr(false) // lower-case name resolves: case-insensitive
	case os.IsNotExist(err):
		return BoolPtr(true)
	default:
		return nil
	}
}

func totalMemoryMB() int64 {
	switch runtime.GOOS {
	case "linux":
		return linuxMemoryMB()
	case "darwin":
		return darwinMemoryMB()
	default:
		return 0
	}
}

func linuxMemoryMB() int64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return kb / 1024
	}
	return 0
}

func darwinMemoryMB() int64 {
	out := commandVersion("sysctl", "-n", "hw.memsize")
	if out == "" {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return 0
	}
	return n / 1024 / 1024
}
