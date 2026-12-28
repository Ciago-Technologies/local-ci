package hermetic

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
	"github.com/Ciago-Technologies/local-ci/internal/gitx"
)

// CacheEntry is the stored outcome of one job run.
type CacheEntry struct {
	Key             string            `json:"key"`
	Job             string            `json:"job"`
	Command         []string          `json:"command,omitempty"`
	Script          bool              `json:"script,omitempty"`
	Image           string            `json:"image,omitempty"`
	FingerprintHash string            `json:"fingerprint_hash"`
	Inputs          map[string]string `json:"inputs,omitempty"`
	ExitCode        int               `json:"exit_code"`
	DurationMS      int64             `json:"duration_ms"`
	CreatedAt       time.Time         `json:"created_at"`
	Tests           []TestResult      `json:"tests,omitempty"`
	// HasArtifacts records whether artifacts were stored with
	// this entry (an entry stored from an empty artifacts dir
	// has HasArtifacts=true and an empty ArtifactFiles list).
	HasArtifacts bool `json:"has_artifacts,omitempty"`
	// ArtifactFiles is the manifest of stored artifact files
	// (slash paths relative to the artifacts dir), used for
	// clean restores.
	ArtifactFiles []string `json:"artifact_files,omitempty"`
	// ArtifactsSkipped lists artifact paths not stored because
	// they were symlinks or special files.
	ArtifactsSkipped []string `json:"artifacts_skipped,omitempty"`
}

// keyMaterial is the canonical cache-key input. Env var values
// are never stored: EnvHashes carries NAME=sha256(value) pairs,
// so a value change busts the key without the value ever
// reaching disk.
type keyMaterial struct {
	FingerprintHash string            `json:"fingerprint_hash"`
	Job             string            `json:"job"`
	Command         []string          `json:"command,omitempty"`
	Script          bool              `json:"script,omitempty"`
	Image           string            `json:"image,omitempty"`
	Inputs          map[string]string `json:"inputs,omitempty"`
	EnvHashes       []string          `json:"env_hashes,omitempty"`
	Services        []string          `json:"services,omitempty"`
	// WorkDir/Shell/ServiceDetail close key-omission holes: the
	// same command in a different working directory or shell, or
	// against a differently-named/configured service, is a
	// different run and must not replay another run's outcome.
	// omitempty keeps pre-existing key material byte-identical
	// when they are unset (contract note in docs/CONTRACTS.md).
	WorkDir       string   `json:"workdir,omitempty"`
	Shell         string   `json:"shell,omitempty"`
	ServiceDetail []string `json:"service_detail,omitempty"`
}

// KeyContext carries the extra key material beyond the original
// CacheKeyWithEnv inputs.
type KeyContext struct {
	WorkDir       string
	Shell         string
	ServiceDetail []string
}

// CacheKey derives the cache key for a job run. See
// CacheKeyWithEnv; this form keys on no env assignments or
// services.
func CacheKey(fingerprintHash, job string, command []string, script bool, image string, inputs map[string]string) (string, error) {
	return CacheKeyWithEnv(fingerprintHash, job, command, script, image, inputs, nil, nil)
}

// CacheKeyWithEnv derives the cache key for a job run: SHA-256
// over the canonical JSON of (fingerprint hash, job, command,
// image, input file hashes, env assignment hashes, service
// images). Same environment + same job + same inputs + same env
// values + same services = same key, on any machine, at any
// time. Inputs cover the working tree by default (see
// CollectInputsDetailed), so editing any source file the job
// reads busts the key.
// KeyMaterialJSON renders the canonical cache-key material:
// the exact JSON bytes CacheKeyWithEnv hashes. It is exported
// for the `localci cache-key` contract command (CCR-1), which
// returns the material alongside the key so a second
// implementation can debug divergence byte-for-byte. The field
// order and omitempty rules here are contract: changing them
// changes every cache key.
func KeyMaterialJSON(fingerprintHash, job string, command []string, script bool, image string, inputs map[string]string, envHashes, services []string) (string, error) {
	return KeyMaterialJSONWithContext(fingerprintHash, job, command, script, image, inputs, envHashes, services, KeyContext{})
}

// KeyMaterialJSONWithContext is KeyMaterialJSON plus workdir,
// shell and service detail (name+env+ports+health) in the key.
func KeyMaterialJSONWithContext(fingerprintHash, job string, command []string, script bool, image string, inputs map[string]string, envHashes, services []string, kc KeyContext) (string, error) {
	data, err := json.Marshal(keyMaterial{
		FingerprintHash: fingerprintHash,
		Job:             job,
		Command:         command,
		Script:          script,
		Image:           image,
		Inputs:          inputs,
		EnvHashes:       sortedCopy(envHashes),
		Services:        sortedCopy(services),
		WorkDir:         kc.WorkDir,
		Shell:           kc.Shell,
		ServiceDetail:   sortedCopy(kc.ServiceDetail),
	})
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func CacheKeyWithEnv(fingerprintHash, job string, command []string, script bool, image string, inputs map[string]string, envHashes, services []string) (string, error) {
	return CacheKeyWithContext(fingerprintHash, job, command, script, image, inputs, envHashes, services, KeyContext{})
}

// CacheKeyWithContext is CacheKeyWithEnv plus KeyContext material.
func CacheKeyWithContext(fingerprintHash, job string, command []string, script bool, image string, inputs map[string]string, envHashes, services []string, kc KeyContext) (string, error) {
	material, err := KeyMaterialJSONWithContext(fingerprintHash, job, command, script, image, inputs, envHashes, services, kc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(material))
	return hex.EncodeToString(sum[:]), nil
}

func sortedCopy(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// EnvKeyHashes converts env assignments ("NAME" or
// "NAME=VALUE", as passed with --env) into sorted
// "NAME=sha256(value)" strings for cache keys and grouping.
// A bare NAME takes its value from the host environment. The
// values themselves are never returned or stored.
func EnvKeyHashes(env []string) []string {
	return envKeyHashes(env, os.LookupEnv)
}

func envKeyHashes(env []string, lookup func(string) (string, bool)) []string {
	byName := map[string]string{}
	for _, e := range env {
		name, value, hasValue := strings.Cut(e, "=")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if !hasValue {
			value, _ = lookup(name)
		}
		sum := sha256.Sum256([]byte(value))
		byName[name] = name + "=" + hex.EncodeToString(sum[:])
	}
	out := make([]string, 0, len(byName))
	for _, v := range byName {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// EnvHash identifies a set of env assignments as one hash (for
// run records and flaky grouping). Empty when no env was passed.
func EnvHash(env []string) string {
	hashes := EnvKeyHashes(env)
	if len(hashes) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(hashes, "\n")))
	return hex.EncodeToString(sum[:])
}

// EnvNamesOf returns the sorted, deduplicated names from env
// assignments (names only — safe to store).
func EnvNamesOf(env []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// SortedServiceImages returns the sorted, deduplicated images
// from --service entries ("postgres:16", "db=postgres:16").
func SortedServiceImages(services []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range services {
		if strings.TrimSpace(s) == "" {
			continue
		}
		img := container.ServiceImage(s)
		if seen[img] {
			continue
		}
		seen[img] = true
		out = append(out, img)
	}
	sort.Strings(out)
	return out
}

// ServiceEntries normalises --service entries to sorted
// "name=image" strings for run records, so replay restores the
// same service names the run used.
func ServiceEntries(services []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range services {
		if strings.TrimSpace(s) == "" {
			continue
		}
		name := strings.TrimPrefix(container.ServiceContainerName(s), "localci-")
		entry := name + "=" + container.ServiceImage(s)
		if seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	sort.Strings(out)
	return out
}

// ServiceKeyDetail renders service specs as cache-key detail:
// name=image plus hashed env assignments, ports and health
// command. Two runs whose services differ only by name or env
// (e.g. POSTGRES_PASSWORD, or db vs cache hostname) must not
// share a cache entry. Env values are hashed, never stored.
func ServiceKeyDetail(specs []container.ServiceSpec) []string {
	var out []string
	for _, spec := range specs {
		health := sha256.Sum256([]byte(spec.HealthCmd))
		out = append(out, fmt.Sprintf("%s=%s|env=%s|ports=%s|health=%s",
			spec.Name, spec.Image,
			strings.Join(EnvKeyHashes(spec.Env), ","),
			strings.Join(sortedCopy(spec.Ports), ","),
			hex.EncodeToString(health[:8])))
	}
	sort.Strings(out)
	return out
}

// InputsResult is the outcome of CollectInputsDetailed.
type InputsResult struct {
	Inputs   map[string]string
	Warnings []string
	// Git reports whether inputs cover the full working tree
	// (true) or fell back to lockfiles+workflow (false, with a
	// loud warning in Warnings).
	Git bool
}

// CollectInputs hashes the files a job's result depends on.
// See CollectInputsDetailed; this form discards warnings and
// exclusions.
func CollectInputs(dir string, fp *fingerprint.Fingerprint, workflowFile string, globs []string) (map[string]string, error) {
	res, err := CollectInputsDetailed(dir, fp, workflowFile, globs, nil, nil)
	if err != nil {
		return nil, err
	}
	return res.Inputs, nil
}

// CollectInputsDetailed hashes the files a job's result
// depends on. By default that is the whole working tree the
// job reads: every git-tracked file plus every untracked
// non-ignored file (git ls-files -co --exclude-standard), each
// content-hashed — so editing any source file busts the cache.
// When dir is not a git repository it falls back to the
// fingerprint's lockfiles plus the workflow file, with a loud
// warning: source changes then do NOT bust the cache unless
// covered by globs. Extra globs (--cache-inputs) are additive
// in both modes and support ** (doublestar) patterns.
//
// LocalCI's own state (.localci/), the cache directory, the
// artifacts directory and the JUnit output file are excluded
// (via excludeDirs/excludeFiles): they are outputs of the run,
// and hashing them would make every run a miss. Keys are slash
// paths relative to dir.
func CollectInputsDetailed(dir string, fp *fingerprint.Fingerprint, workflowFile string, globs []string, excludeDirs, excludeFiles []string) (InputsResult, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return InputsResult{}, err
	}
	excl := newExcluder(absDir, excludeDirs, excludeFiles)
	res := InputsResult{Inputs: map[string]string{}}

	files, gitOK := gitTreeFiles(absDir)
	if gitOK {
		res.Git = true
		for _, rel := range files {
			if excl.excluded(rel) {
				continue
			}
			h, warn, err := hashTreeFile(absDir, rel)
			if err != nil {
				return InputsResult{}, err
			}
			if warn != "" {
				res.Warnings = append(res.Warnings, warn)
			}
			if h != "" {
				res.Inputs[rel] = h
			}
		}
	} else {
		res.Warnings = append(res.Warnings,
			"WARNING: "+dir+" is not a git repository — cache inputs cover lockfiles and the workflow file only, so source changes will NOT bust the cache. Pass --cache-inputs for the files this job reads, or run inside a git checkout.")
		if fp != nil {
			for p, h := range fp.Lockfiles {
				res.Inputs[filepath.ToSlash(p)] = h
			}
		}
	}

	if workflowFile != "" {
		path := resolveWorkflowPath(absDir, workflowFile)
		h, err := HashFile(path)
		if err != nil {
			return InputsResult{}, fmt.Errorf("hashing workflow input: %w", err)
		}
		rel, err := filepath.Rel(absDir, path)
		if err != nil {
			rel = filepath.Base(path)
		}
		res.Inputs[filepath.ToSlash(rel)] = h
	}

	for _, g := range globs {
		if err := collectGlob(absDir, g, excl, &res); err != nil {
			return InputsResult{}, err
		}
	}
	return res, nil
}

// resolveWorkflowPath finds the workflow file: as given when it
// exists (absolute or cwd-relative), else relative to dir.
func resolveWorkflowPath(absDir, workflowFile string) string {
	if filepath.IsAbs(workflowFile) {
		return workflowFile
	}
	if _, err := os.Stat(workflowFile); err == nil {
		abs, err := filepath.Abs(workflowFile)
		if err == nil {
			return abs
		}
		return workflowFile
	}
	return filepath.Join(absDir, workflowFile)
}

// excluder decides whether a slash-relative path is excluded
// from cache inputs.
type excluder struct {
	dirs  []string // slash-relative dir prefixes ("" = the root itself is never excluded wholesale)
	files map[string]bool
}

func newExcluder(absDir string, excludeDirs, excludeFiles []string) *excluder {
	e := &excluder{files: map[string]bool{}, dirs: []string{".localci", ".git"}}
	relOf := func(p string) (string, bool) {
		if p == "" {
			return "", false
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		rel, err := filepath.Rel(absDir, abs)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false // outside the tree: nothing to exclude
		}
		return filepath.ToSlash(rel), true
	}
	for _, d := range excludeDirs {
		if rel, ok := relOf(d); ok && rel != "." {
			e.dirs = append(e.dirs, rel)
		}
	}
	for _, f := range excludeFiles {
		if rel, ok := relOf(f); ok {
			e.files[rel] = true
		}
	}
	return e
}

func (e *excluder) excluded(rel string) bool {
	rel = filepath.ToSlash(rel)
	if e.files[rel] {
		return true
	}
	for _, d := range e.dirs {
		if rel == d || strings.HasPrefix(rel, d+"/") {
			return true
		}
	}
	return false
}

// gitTreeFiles lists tracked + untracked non-ignored files
// (slash-relative). ok=false when dir is not a git work tree
// or git is unavailable.
func gitTreeFiles(absDir string) (files []string, ok bool) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, false
	}
	out, err := gitOutput(absDir, "ls-files", "-co", "--exclude-standard", "-z")
	if err != nil {
		return nil, false
	}
	seen := map[string]bool{}
	for _, p := range strings.Split(string(out), "\x00") {
		p = filepath.ToSlash(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		files = append(files, p)
	}
	sort.Strings(files)
	return files, true
}

// gitOutput runs git in dir with a scrubbed env and a timeout.
func gitOutput(dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	full := gitx.Args(dir, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = scrubbedGitEnv()
	cmd.WaitDelay = 2 * time.Second
	return cmd.Output()
}

func scrubbedGitEnv() []string {
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	for _, k := range []string{"PATH", "HOME", "TMPDIR", "SYSTEMROOT", "WINDIR", "PATHEXT", "USERPROFILE"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// deletedFileHash marks a tracked file deleted from the
// working tree: its absence is part of the tree identity.
var deletedFileHash = func() string {
	sum := sha256.Sum256([]byte("localci:deleted-file"))
	return hex.EncodeToString(sum[:])
}()

// hashTreeFile hashes one tree file. Symlinks hash their target
// text (never followed); deleted tracked files hash as a
// deletion marker; directories (submodules) are skipped with a
// warning.
func hashTreeFile(absDir, rel string) (hash, warning string, err error) {
	full := filepath.Join(absDir, filepath.FromSlash(rel))
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return deletedFileHash, "", nil
		}
		return "", "", err
	}
	if info.IsDir() {
		return "", fmt.Sprintf("cache input %s is a directory (submodule?) — skipped; its contents are not covered", rel), nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(full)
		if err != nil {
			return "", "", err
		}
		sum := sha256.Sum256([]byte("localci:symlink:" + target))
		return hex.EncodeToString(sum[:]), "", nil
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Sprintf("cache input %s is not a regular file — skipped", rel), nil
	}
	h, err := HashFile(full)
	return h, "", err
}

// collectGlob resolves one --cache-inputs glob against the
// tree. ** matches any number of path segments (including
// zero, so src/**/*.go matches src/a.go). A glob matching a
// directory expands recursively with a warning; a glob
// matching nothing warns instead of silently covering nothing.
func collectGlob(absDir, glob string, excl *excluder, res *InputsResult) error {
	pattern := filepath.ToSlash(strings.TrimSpace(glob))
	if pattern == "" {
		return nil
	}
	if filepath.IsAbs(glob) {
		rel, err := filepath.Rel(absDir, glob)
		if err != nil || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("cache input glob %q escapes --dir", glob)
		}
		pattern = filepath.ToSlash(rel)
	}
	pattern = strings.TrimPrefix(pattern, "./")
	// Validate non-** segments as path.Match patterns.
	for _, seg := range strings.Split(pattern, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("cache input glob %q: %w", glob, err)
		}
	}
	matched := 0
	var walkErr error
	_ = filepath.WalkDir(absDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(absDir, p)
		if rerr != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			if matchGlob(pattern, relSlash) {
				// Directory glob: expand recursively.
				matched++
				res.Warnings = append(res.Warnings,
					fmt.Sprintf("cache input glob %q matched directory %s — expanded recursively", glob, relSlash))
				return filepath.WalkDir(p, func(p2 string, d2 os.DirEntry, err2 error) error {
					if err2 != nil || d2.IsDir() {
						return nil
					}
					rel2, _ := filepath.Rel(absDir, p2)
					addGlobFile(absDir, filepath.ToSlash(rel2), d2, excl, res)
					return nil
				})
			}
			return nil
		}
		if matchGlob(pattern, relSlash) {
			matched++
			addGlobFile(absDir, relSlash, d, excl, res)
		}
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	if matched == 0 {
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("cache input glob %q matched nothing — it covers no files", glob))
	}
	return nil
}

func addGlobFile(absDir, rel string, d os.DirEntry, excl *excluder, res *InputsResult) {
	if excl.excluded(rel) {
		return
	}
	if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
		res.Warnings = append(res.Warnings,
			fmt.Sprintf("cache input %s is a symlink or special file — skipped (never hashed through a symlink)", rel))
		return
	}
	h, err := HashFile(filepath.Join(absDir, filepath.FromSlash(rel)))
	if err != nil {
		res.Warnings = append(res.Warnings, fmt.Sprintf("hashing cache input %s: %v", rel, err))
		return
	}
	res.Inputs[rel] = h
}

// matchGlob reports whether slash path rel matches pattern,
// with ** matching zero or more whole segments.
func matchGlob(pattern, rel string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(rel, "/"))
}

func matchSegments(pat, parts []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(parts); i++ {
				if matchSegments(pat[1:], parts[i:]) {
					return true
				}
			}
			return false
		}
		if len(parts) == 0 {
			return false
		}
		ok, err := path.Match(pat[0], parts[0])
		if err != nil || !ok {
			return false
		}
		pat, parts = pat[1:], parts[1:]
	}
	return len(parts) == 0
}

// TreeHash identifies a working tree by its input hashes:
// SHA-256 over sorted "path=hash" lines.
func TreeHash(inputs map[string]string) string {
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%s\n", k, inputs[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// GitDirty reports whether the working tree has uncommitted
// changes (tracked modifications or untracked non-ignored
// files), ignoring LocalCI's own state and excluded paths.
func GitDirty(dir string, excludeDirs, excludeFiles []string) (bool, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	out, err := gitOutput(absDir, "status", "--porcelain=v1")
	if err != nil {
		return false, err
	}
	excl := newExcluder(absDir, excludeDirs, excludeFiles)
	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 4 {
			continue
		}
		p := strings.TrimSpace(line[3:])
		if i := strings.Index(p, " -> "); i >= 0 {
			p = p[i+4:]
		}
		p = strings.Trim(p, `"`)
		if p == "" || excl.excluded(filepath.ToSlash(p)) {
			continue
		}
		return true, nil
	}
	return false, nil
}

// HashFile returns the SHA-256 of a file's contents.
func HashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// validCacheKey reports whether key is safe to use as a single
// path segment under the cache dir. Issued keys are 64-char hex,
// but the security requirement is narrower: keys reach entryDir
// from directory listings, stored JSON and callers, so anything
// that could traverse (separators, "." or "..") is refused
// before it becomes a path.
func validCacheKey(key string) bool {
	if key == "" || len(key) > 128 || key == "." || key == ".." {
		return false
	}
	for _, r := range key {
		ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r == '-' || r == '_' || r == '.'
		if !ok {
			return false
		}
	}
	return true
}

func entryDir(cacheDir, key string) string {
	return filepath.Join(cacheDir, key)
}

// safeJoin joins rel onto root rejecting absolute paths and ".."
// escapes (lexical containment; symlink components are checked
// separately by copyTree before writing).
func safeJoin(root, rel string) (string, error) {
	if strings.ContainsRune(rel, '\x00') || filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return "", fmt.Errorf("path %q escapes destination", rel)
	}
	clean := filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes destination", rel)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	joined := filepath.Join(absRoot, clean)
	r, err := filepath.Rel(absRoot, joined)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes destination", rel)
	}
	return joined, nil
}

// symlinkUnder reports whether any existing component of
// root/rel is a symlink.
func symlinkUnder(root, rel string) bool {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return true
	}
	cur := absRoot
	for _, part := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return true
		}
	}
	return false
}

// corruptReason diagnoses a cache entry directory. "" means the
// entry is valid; anything else is why it counts as corrupt or
// partial (and therefore as a miss, never an error).
func corruptReason(cacheDir, name string) string {
	if !validCacheKey(name) {
		return "invalid entry name"
	}
	data, err := readFileCapped(filepath.Join(entryDir(cacheDir, name), "result.json"), maxCacheResultBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return "partial entry (missing result.json)"
		}
		return "unreadable result.json: " + err.Error()
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" || trimmed == "{}" {
		return "empty entry (no recorded outcome)"
	}
	var e CacheEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return "corrupt result.json: " + err.Error()
	}
	if e.Key != name {
		return fmt.Sprintf("key mismatch (stored key %q does not match entry directory)", e.Key)
	}
	if e.CreatedAt.IsZero() {
		return "missing created_at (partial entry)"
	}
	if e.ExitCode < 0 || e.ExitCode > 255 {
		return fmt.Sprintf("exit_code %d out of range 0-255 (corrupt/forged entry)", e.ExitCode)
	}
	if e.DurationMS < 0 {
		return "negative duration_ms (corrupt/forged entry)"
	}
	return ""
}

// maxCacheResultBytes caps result.json reads: a planted entry
// must not exhaust memory. Inputs/tests for real jobs fit well
// under this.
const maxCacheResultBytes = 32 << 20

// readFileCapped reads at most capBytes; larger = error.
func readFileCapped(path string, capBytes int64) ([]byte, error) {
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
		return nil, fmt.Errorf("%s exceeds %d bytes", path, capBytes)
	}
	return data, nil
}

// readLogTailCapped reads only the last MaxCacheLogBytes of a
// stored log (plus truncation marker when capped), however
// large a planted log.txt is.
func readLogTailCapped(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	size := info.Size()
	if size > MaxCacheLogBytes {
		if _, err := f.Seek(size-MaxCacheLogBytes, io.SeekStart); err != nil {
			return ""
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxCacheLogBytes))
	if err != nil {
		return ""
	}
	if size > MaxCacheLogBytes {
		return fmt.Sprintf("[localci: log truncated — showing last %d of %d bytes]\n", MaxCacheLogBytes, size) + string(data)
	}
	return string(data)
}

// CacheGet loads a cache entry and its log. found=false means a
// miss — including corrupt or partial entries, which are
// treated as misses (and overwritten by the next CachePut),
// never as errors. An invalid key argument is an error.
func CacheGet(cacheDir, key string) (entry *CacheEntry, log string, found bool, err error) {
	if !validCacheKey(key) {
		return nil, "", false, fmt.Errorf("invalid cache key %q", key)
	}
	if err := checkLocalciSymlinks(cacheDir); err != nil {
		return nil, "", false, err
	}
	if info, err := os.Lstat(entryDir(cacheDir, key)); err == nil && info.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(entryDir(cacheDir, key)) // planted link: unlink, never follow
		return nil, "", false, nil
	}
	if _, err := os.Stat(entryDir(cacheDir, key)); err != nil {
		if os.IsNotExist(err) {
			return nil, "", false, nil
		}
		return nil, "", false, err
	}
	if reason := corruptReason(cacheDir, key); reason != "" {
		return nil, "", false, nil // corrupt/partial: miss
	}
	data, err := readFileCapped(filepath.Join(entryDir(cacheDir, key), "result.json"), maxCacheResultBytes)
	if err != nil {
		return nil, "", false, nil
	}
	var e CacheEntry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, "", false, nil
	}
	// J2: when verify keys are configured, unsigned/invalid entries
	// are a miss + evict, never an error.
	if ok, verr := verifyEntryDir(entryDir(cacheDir, key), e); verr != nil {
		return nil, "", false, verr
	} else if !ok {
		_ = removeAllState(entryDir(cacheDir, key))
		return nil, "", false, nil
	}
	return &e, readLogTailCapped(filepath.Join(entryDir(cacheDir, key), "log.txt")), true, nil
}

// CacheGetBound is CacheGet plus binding verification: the
// stored entry's job/command/script/image/fingerprint must
// match the current run's, otherwise it is a miss. The key is a
// hash of that material, but a planted/forged entry directory
// (shared cache, restored backup, another job's entry copied
// under this key) must never replay a different job's outcome
// under this key. Empty expected fields are not compared
// (legacy callers); command is compared element-wise when set.
func CacheGetBound(cacheDir, key string, expect CacheEntry) (entry *CacheEntry, log string, found bool, err error) {
	entry, log, found, err = CacheGet(cacheDir, key)
	if err != nil || !found {
		return entry, log, found, err
	}
	if expect.Job != "" && entry.Job != expect.Job ||
		expect.FingerprintHash != "" && entry.FingerprintHash != expect.FingerprintHash ||
		expect.Image != "" && entry.Image != expect.Image ||
		entry.Script != expect.Script && len(expect.Command) > 0 {
		return nil, "", false, nil
	}
	if len(expect.Command) > 0 {
		if len(entry.Command) != len(expect.Command) {
			return nil, "", false, nil
		}
		for i := range expect.Command {
			if entry.Command[i] != expect.Command[i] {
				return nil, "", false, nil
			}
		}
	}
	return entry, log, true, nil
}

// MaxCacheLogBytes caps the log stored with a cache entry: the
// tail is kept (the end of a run is what explains it) with a
// truncation marker.
const MaxCacheLogBytes = 4 * 1024 * 1024

func capLogTail(log string, maxBytes int) string {
	if len(log) <= maxBytes {
		return log
	}
	marker := fmt.Sprintf("[localci: log truncated — showing last %d of %d bytes]\n", maxBytes, len(log))
	return marker + log[len(log)-maxBytes:]
}

// CachePut stores a run outcome. See CachePutWithReport.
func CachePut(cacheDir string, entry CacheEntry, log string, artifactsDir string) error {
	_, err := CachePutWithReport(cacheDir, entry, log, artifactsDir)
	return err
}

// CachePutWithReport stores a run outcome atomically: the
// entry is built in a temp directory (result.json written
// last) and renamed into place, so a crash mid-write leaves
// either the old entry or a temp directory — never a torn
// entry. When artifactsDir is non-empty it must exist (a
// missing artifacts dir is an error, not silent success); its
// regular files are copied and recorded in a manifest.
// Symlinks and special files are skipped and returned in
// skipped. The stored log is capped at MaxCacheLogBytes (tail).
func CachePutWithReport(cacheDir string, entry CacheEntry, log string, artifactsDir string) (skipped []string, err error) {
	return cachePut(cacheDir, entry, artifactsDir, func(tmp string) error {
		return os.WriteFile(filepath.Join(tmp, "log.txt"), []byte(capLogTail(log, MaxCacheLogBytes)), 0o600)
	})
}

// CachePutWithLogFile is CachePutWithReport with the log taken
// from a file (streamed, tail-capped) instead of memory, so
// arbitrarily large run output never has to be held whole.
func CachePutWithLogFile(cacheDir string, entry CacheEntry, logPath string, artifactsDir string) (skipped []string, err error) {
	return cachePut(cacheDir, entry, artifactsDir, func(tmp string) error {
		return writeCappedLogFile(logPath, filepath.Join(tmp, "log.txt"))
	})
}

func cachePut(cacheDir string, entry CacheEntry, artifactsDir string, writeLog func(tmp string) error) ([]string, error) {
	if !validCacheKey(entry.Key) {
		return nil, fmt.Errorf("invalid cache key %q", entry.Key)
	}
	if artifactsDir != "" {
		info, err := os.Stat(artifactsDir)
		if err != nil {
			return nil, fmt.Errorf("cache artifacts directory %s: %w", artifactsDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("cache artifacts path %s is not a directory", artifactsDir)
		}
	}
	if err := ensureStateDir(cacheDir); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(cacheDir, ".tmp-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = removeAllState(tmp) }()

	var skipped []string
	if artifactsDir != "" {
		dst := filepath.Join(tmp, "artifacts")
		copied, sk, err := copyTreeWithReport(artifactsDir, dst)
		if err != nil {
			return nil, err
		}
		skipped = sk
		entry.HasArtifacts = true
		entry.ArtifactFiles = copied
		entry.ArtifactsSkipped = sk
	}
	if err := writeLog(tmp); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return nil, err
	}
	// result.json goes last: an entry without it is visibly
	// partial, never mistaken for a complete outcome.
	if err := writeFileSync(filepath.Join(tmp, "result.json"), append(data, '\n'), 0o600); err != nil {
		return nil, err
	}
	// J2: sign when a signing key is configured (no key = unsigned,
	// exactly as before). A configured-but-broken key is an error.
	if err := signEntryDir(tmp, entry); err != nil {
		return nil, err
	}
	final := entryDir(cacheDir, entry.Key)
	if info, err := os.Lstat(final); err == nil && info.Mode()&os.ModeSymlink != 0 {
		_ = os.Remove(final) // planted link: unlink, never follow
	}
	if _, err := os.Stat(final); err == nil {
		backup := filepath.Join(cacheDir, ".old-"+randomHex(8))
		if err := os.Rename(final, backup); err != nil {
			return nil, err
		}
		if err := os.Rename(tmp, final); err != nil {
			_ = os.Rename(backup, final) // best-effort restore
			return nil, err
		}
		_ = removeAllState(backup)
	} else if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	return skipped, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func writeFileSync(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// writeCappedLogFile copies the last MaxCacheLogBytes of
// srcPath to dstPath, with a truncation marker when capped.
func writeCappedLogFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	dst, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	size := info.Size()
	if size > MaxCacheLogBytes {
		if _, err := fmt.Fprintf(dst, "[localci: log truncated — showing last %d of %d bytes]\n", MaxCacheLogBytes, size); err != nil {
			_ = dst.Close()
			return err
		}
		if _, err := src.Seek(size-MaxCacheLogBytes, io.SeekStart); err != nil {
			_ = dst.Close()
			return err
		}
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}

// EntryHasArtifacts reports whether a cache entry stored
// artifacts (including an explicitly stored empty set).
// Legacy entries without a manifest count when their artifacts
// directory holds at least one file.
func EntryHasArtifacts(cacheDir string, entry *CacheEntry) bool {
	if entry == nil {
		return false
	}
	if entry.HasArtifacts {
		return true
	}
	src := filepath.Join(entryDir(cacheDir, entry.Key), "artifacts")
	found := false
	_ = filepath.WalkDir(src, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			found = true
		}
		return nil
	})
	return found
}

// artifactsMarker is the file a restore leaves in the
// destination recording exactly which files it placed there,
// so the next restore can remove files the new entry no
// longer contains (clean restore) without touching anything
// else in the directory.
const artifactsMarker = ".localci-artifacts-manifest.json"

// artifactsManifest records exactly which files a restore
// placed in the destination, with their content hashes. The
// hashes are the deletion proof for the next restore: a file is
// removed only when its current content still hashes to the
// recorded value (i.e. it is the unmodified file the previous
// restore placed). A manifest planted in the destination can
// therefore never cause deletion of files LocalCI did not
// restore, and a user-edited restored file is kept. Legacy
// manifests (bare path list, no hashes) prove nothing, so no
// deletion happens from them.
type artifactsManifest struct {
	Files  []artifactsManifestFile `json:"files"`
	Legacy []string                `json:"-"`
}

type artifactsManifestFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func (m *artifactsManifest) UnmarshalJSON(data []byte) error {
	var raw struct {
		Files json.RawMessage `json:"files"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw.Files) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw.Files, &m.Files); err == nil {
		return nil
	}
	return json.Unmarshal(raw.Files, &m.Legacy)
}

// CacheRestoreArtifacts copies a hit entry's stored artifacts
// into destDir with a clean, manifest-based restore: files a
// previous restore provably placed there (hash match) that the
// new entry does not contain are removed first, then the
// entry's files are copied. Returns false when the entry stored
// no artifacts. Refuses a symlinked destination root or marker,
// symlinked .localci state components, and destinations inside
// .git/.github (restored artifacts must never rewrite VCS or
// workflow configuration).
func CacheRestoreArtifacts(cacheDir, key, destDir string) (bool, error) {
	if !validCacheKey(key) {
		return false, fmt.Errorf("invalid cache key %q", key)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return false, err
	}
	for _, part := range strings.Split(absDest, string(filepath.Separator)) {
		if part == ".git" || part == ".github" || part == ".localci" {
			return false, fmt.Errorf("refusing to restore artifacts into %s: destinations inside .git/.github/.localci are not allowed", destDir)
		}
	}
	if err := checkLocalciSymlinks(destDir); err != nil {
		return false, err
	}
	if info, err := os.Lstat(destDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing to restore artifacts into symlinked destination %s", destDir)
	}
	entry, _, found, err := CacheGet(cacheDir, key)
	if err != nil {
		return false, err
	}
	if !found || !EntryHasArtifacts(cacheDir, entry) {
		return false, nil
	}
	src := filepath.Join(entryDir(cacheDir, key), "artifacts")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return false, err
	}
	// Re-check after MkdirAll (a racing plant must not win).
	if info, err := os.Lstat(destDir); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing to restore artifacts into symlinked destination %s", destDir)
	}
	markerPath := filepath.Join(destDir, artifactsMarker)
	if info, err := os.Lstat(markerPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("refusing to restore artifacts: marker %s is a symlink", markerPath)
	}
	newFiles := entry.ArtifactFiles
	if newFiles == nil {
		// Legacy entry: manifest is whatever the artifacts
		// directory holds.
		newFiles, _ = listTreeFiles(src)
	}
	newSet := map[string]bool{}
	for _, f := range newFiles {
		if protectedArtifactPath(f) {
			return false, fmt.Errorf("refusing to restore artifacts: entry lists protected path %q (.git/.github/.localci are never restored)", f)
		}
		if _, err := safeJoin(destDir, f); err != nil {
			return false, fmt.Errorf("refusing to restore artifacts: entry lists escaping path %q", f)
		}
		newSet[f] = true
	}
	// Remove only files the previous restore provably placed
	// (recorded hash still matches current content) that this
	// entry does not contain. Legacy manifests carry no hashes
	// and cause no deletions.
	if prev, err := readArtifactsManifest(destDir); err == nil {
		for _, pf := range prev.Files {
			f := pf.Path
			if newSet[f] || f == artifactsMarker || pf.SHA256 == "" || protectedArtifactPath(f) {
				continue // manifest deletion never touches protected paths
			}
			target, err := safeJoin(destDir, f)
			if err != nil {
				continue
			}
			if symlinkUnder(destDir, f) {
				continue // never delete through a symlink
			}
			info, err := os.Lstat(target)
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			h, err := HashFile(target)
			if err != nil || h != pf.SHA256 {
				continue // not proven ours (planted or edited): keep
			}
			_ = os.Remove(target)
		}
	}
	// Copy ONLY manifest-listed files: extra files planted in
	// the entry's artifacts tree after storing (or by a forged
	// entry) are not restored.
	copied, err := copyListedFiles(src, destDir, newFiles)
	if err != nil {
		return false, err
	}
	manifest := artifactsManifest{}
	for _, f := range copied {
		h, err := HashFile(filepath.Join(destDir, filepath.FromSlash(f)))
		if err != nil {
			return false, err
		}
		manifest.Files = append(manifest.Files, artifactsManifestFile{Path: f, SHA256: h})
	}
	if manifest.Files == nil {
		manifest.Files = []artifactsManifestFile{}
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		return false, err
	}
	// Atomic marker write via an unpredictable temp file.
	tmpFile, err := os.CreateTemp(destDir, ".localci-marker-*")
	if err != nil {
		return false, err
	}
	tmpName := tmpFile.Name()
	defer os.Remove(tmpName)
	if _, err := tmpFile.Write(append(data, '\n')); err != nil {
		_ = tmpFile.Close()
		return false, err
	}
	if err := tmpFile.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, markerPath); err != nil {
		return false, err
	}
	return true, nil
}

func readArtifactsManifest(destDir string) (artifactsManifest, error) {
	var m artifactsManifest
	markerPath := filepath.Join(destDir, artifactsMarker)
	if info, err := os.Lstat(markerPath); err != nil {
		return m, err
	} else if info.Mode()&os.ModeSymlink != 0 {
		return m, fmt.Errorf("artifacts marker is a symlink")
	}
	data, err := readFileCapped(markerPath, 4<<20)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	return m, nil
}

func listTreeFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

// copyListedFiles copies exactly the listed slash-relative
// files from src to dst with the same symlink/escape guards as
// copyTreeWithReport. A listed file missing from src, symlinked,
// or protected is an error (the entry does not match its
// manifest — fail closed rather than restore a subset silently).
func copyListedFiles(src, dst string, files []string) ([]string, error) {
	var copied []string
	for _, rel := range files {
		if protectedArtifactPath(rel) {
			return nil, fmt.Errorf("refusing to copy protected artifact path %q", rel)
		}
		srcPath, err := safeJoin(src, rel)
		if err != nil {
			return nil, err
		}
		target, err := safeJoin(dst, rel)
		if err != nil {
			return nil, err
		}
		if symlinkUnder(src, rel) || symlinkUnder(dst, rel) {
			return nil, fmt.Errorf("refusing to copy artifact %q through a symlink", rel)
		}
		info, err := os.Lstat(srcPath)
		if err != nil {
			return nil, fmt.Errorf("artifact %q listed in manifest but missing from entry: %w", rel, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("artifact %q is not a regular file", rel)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, err
		}
		if symlinkUnder(dst, rel) {
			return nil, fmt.Errorf("refusing to overwrite symlink at %s", rel)
		}
		if err := copyFileStream(srcPath, target, info.Mode().Perm()); err != nil {
			return nil, err
		}
		copied = append(copied, filepath.ToSlash(rel))
	}
	sort.Strings(copied)
	return copied, nil
}

// protectedArtifactPath reports whether a slash-relative
// artifact path touches VCS/workflow/LocalCI state at any
// depth (.git, .github, .localci). Restored artifacts must
// never rewrite those, however the entry/manifest was crafted.
func protectedArtifactPath(rel string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		switch strings.ToLower(seg) {
		case ".git", ".github", ".localci":
			return true
		}
	}
	return false
}

// copyTree copies regular files from src to dst. See
// copyTreeWithReport.
func copyTree(src, dst string) error {
	_, _, err := copyTreeWithReport(src, dst)
	return err
}

// copyTreeWithReport copies regular files from src to dst,
// returning the copied files (slash-relative, sorted) and the
// paths skipped as symlinks or special files. Destinations go
// through safeJoin, symlinks are never followed on either side
// (a symlinked source file's target is not copied, and a
// symlinked destination component is refused), and file
// contents stream through io.Copy instead of being loaded
// whole.
func copyTreeWithReport(src, dst string) (copied, skipped []string, err error) {
	err = filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return os.MkdirAll(dst, 0o755)
		}
		if protectedArtifactPath(rel) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			skipped = append(skipped, filepath.ToSlash(rel))
			return nil // never store/restore VCS/workflow/state paths
		}
		target, err := safeJoin(dst, rel)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if symlinkUnder(dst, rel) {
				return fmt.Errorf("refusing to copy through symlinked directory %s", rel)
			}
			return os.MkdirAll(target, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			skipped = append(skipped, filepath.ToSlash(rel))
			return nil // never copy through symlinks or special files
		}
		if symlinkUnder(dst, rel) {
			return fmt.Errorf("refusing to overwrite symlink at %s", rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if err := copyFileStream(p, target, info.Mode().Perm()); err != nil {
			return err
		}
		copied = append(copied, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(copied)
	sort.Strings(skipped)
	return copied, skipped, err
}

func copyFileStream(srcPath, dstPath string, perm os.FileMode) error {
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.CreateTemp(filepath.Dir(dstPath), ".localci-tmp-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	defer os.Remove(tmp)
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Chmod(perm); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dstPath)
}

// CacheEntryInfo is one row of `localci cache list`. Corrupt
// rows surface damaged entry directories (DirName + Reason)
// instead of hiding them.
type CacheEntryInfo struct {
	Entry   CacheEntry
	Size    int64
	Corrupt bool
	DirName string
	Reason  string
}

// CacheList returns all entries, valid ones newest first, then
// corrupt/partial directories by name.
func CacheList(cacheDir string) ([]CacheEntryInfo, error) {
	if err := checkLocalciSymlinks(cacheDir); err != nil {
		return nil, err
	}
	dirs, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var valid, corrupt []CacheEntryInfo
	for _, d := range dirs {
		if !d.IsDir() || isTempEntryDir(d.Name()) {
			continue
		}
		size := dirSize(entryDir(cacheDir, d.Name()))
		if reason := corruptReason(cacheDir, d.Name()); reason != "" {
			corrupt = append(corrupt, CacheEntryInfo{
				Entry: CacheEntry{Key: d.Name()}, Size: size,
				Corrupt: true, DirName: d.Name(), Reason: reason,
			})
			continue
		}
		entry, _, found, err := CacheGet(cacheDir, d.Name())
		if err != nil || !found {
			corrupt = append(corrupt, CacheEntryInfo{
				Entry: CacheEntry{Key: d.Name()}, Size: size,
				Corrupt: true, DirName: d.Name(), Reason: "unreadable entry",
			})
			continue
		}
		valid = append(valid, CacheEntryInfo{Entry: *entry, Size: size, DirName: d.Name()})
	}
	sort.Slice(valid, func(i, j int) bool {
		return valid[i].Entry.CreatedAt.After(valid[j].Entry.CreatedAt)
	})
	sort.Slice(corrupt, func(i, j int) bool { return corrupt[i].DirName < corrupt[j].DirName })
	return append(valid, corrupt...), nil
}

func isTempEntryDir(name string) bool {
	return strings.HasPrefix(name, ".tmp-") || strings.HasPrefix(name, ".old-")
}

func dirSize(root string) int64 {
	var size int64
	_ = filepath.Walk(root, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			size += info.Size()
		}
		return nil
	})
	return size
}

// CachePrune removes cache entries older than olderThan
// (olderThan == 0 removes every valid entry), plus every
// corrupt or partial entry directory and stale temp directory
// regardless of age. Removal is always by directory name
// (validated with validCacheKey), never by a key read from
// stored JSON, so a forged entry cannot redirect the delete.
// Returns how many directories were removed.
func CachePrune(cacheDir string, olderThan time.Duration, now time.Time) (int, error) {
	if err := checkLocalciSymlinks(cacheDir); err != nil {
		return 0, err
	}
	dirs, err := os.ReadDir(cacheDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	removed := 0
	for _, d := range dirs {
		name := d.Name()
		if d.Type()&os.ModeSymlink != 0 {
			// Planted link with an entry/temp name: unlink it
			// (never its target); other links are left alone.
			if validCacheKey(name) || isTempEntryDir(name) {
				if err := os.Remove(entryDir(cacheDir, name)); err == nil {
					removed++
				}
			}
			continue
		}
		if !d.IsDir() {
			continue
		}
		if isTempEntryDir(name) {
			if err := removeAllState(entryDir(cacheDir, name)); err != nil {
				return removed, err
			}
			removed++
			continue
		}
		if !validCacheKey(name) {
			continue // never RemoveAll an unvalidated name
		}
		remove := false
		if reason := corruptReason(cacheDir, name); reason != "" {
			remove = true // corrupt/partial entries are useless
		} else if olderThan == 0 {
			remove = true
		} else if entry, _, found, _ := CacheGet(cacheDir, name); found && now.Sub(entry.CreatedAt) > olderThan {
			remove = true
		}
		if remove {
			if err := removeAllState(entryDir(cacheDir, name)); err != nil {
				return removed, err
			}
			removed++
		}
	}
	return removed, nil
}

// maxAgeDays caps ParseAge: time.Duration overflows beyond
// ~106751 days, and an age that large is a typo, not intent.
const maxAgeDays = 106751

// ParseAge parses "30d", "2w", "12h", "45m" or a Go duration.
// Negative ages are rejected. "0" (or "0d") is valid and means
// "all" for pruning — deliberately, and documented in the CLI
// help.
func ParseAge(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("empty age")
	}
	unit := s[len(s)-1]
	num := s[:len(s)-1]
	switch unit {
	case 'd', 'w':
		n, err := strconv.ParseInt(num, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid age %q (use e.g. 30d, 2w, 12h)", s)
		}
		if n < 0 {
			return 0, fmt.Errorf("invalid age %q: negative ages are not allowed", s)
		}
		// Bound BEFORE multiplying: n*7 overflows int64 for
		// huge week counts and could wrap to a small/negative
		// age that passes the cap.
		if unit == 'w' && n > maxAgeDays/7 {
			return 0, fmt.Errorf("invalid age %q: too large (maximum %dd)", s, maxAgeDays)
		}
		days := n
		if unit == 'w' {
			days = n * 7
		}
		if days > maxAgeDays {
			return 0, fmt.Errorf("invalid age %q: too large (maximum %dd)", s, maxAgeDays)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	default:
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid age %q (use e.g. 30d, 2w, 12h)", s)
		}
		if d < 0 {
			return 0, fmt.Errorf("invalid age %q: negative ages are not allowed", s)
		}
		return d, nil
	}
}

// LogTail returns the last n lines of a log.
func LogTail(log string, n int) string {
	if n <= 0 {
		return ""
	}
	lines := strings.Split(strings.TrimRight(log, "\n"), "\n")
	if len(lines) <= n {
		return log
	}
	return strings.Join(lines[len(lines)-n:], "\n") + "\n"
}

// MaxRunOutputBytes caps the run output held in memory: the
// tail is kept for display and parsing fallbacks while the
// full output streams to a spill file.
const MaxRunOutputBytes = 16 * 1024 * 1024

// OutputBuffer is a concurrency-safe, tail-capped buffer for
// run output. Once the cap is exceeded only the last capBytes
// are retained; Total and Truncated report what happened so
// callers can note the spill.
type OutputBuffer struct {
	mu        sync.Mutex
	buf       []byte
	capBytes  int
	total     int64
	truncated bool
}

// NewOutputBuffer returns an OutputBuffer keeping the last
// capBytes of output (MaxRunOutputBytes when capBytes <= 0).
func NewOutputBuffer(capBytes int) *OutputBuffer {
	if capBytes <= 0 {
		capBytes = MaxRunOutputBytes
	}
	return &OutputBuffer{capBytes: capBytes}
}

// Write appends p, dropping the oldest bytes beyond the cap.
func (b *OutputBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += int64(len(p))
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.capBytes {
		b.buf = append([]byte{}, b.buf[len(b.buf)-b.capBytes:]...)
		b.truncated = true
	}
	return len(p), nil
}

// String returns the retained tail as a string.
func (b *OutputBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Total returns the total bytes ever written.
func (b *OutputBuffer) Total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

// Truncated reports whether output exceeded the in-memory cap.
func (b *OutputBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// SpillNote explains the truncation for display, or "" when
// nothing was truncated.
func (b *OutputBuffer) SpillNote() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.truncated {
		return ""
	}
	return fmt.Sprintf("output exceeded the %d-byte in-memory cap (%d bytes total) — showing the tail; the full log was streamed to the cache log file", b.capBytes, b.total)
}

// ResolveAgainstDir resolves p against dir when p is relative;
// absolute paths pass through unchanged. Empty stays empty.
func ResolveAgainstDir(dir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}
