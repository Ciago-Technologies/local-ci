// Package fingerprint defines the environment fingerprint LocalCI
// captures locally and in CI, and compares with diff.
//
// Privacy rule: env var names only, never values — unless the user
// explicitly opts in with --include-values for specific, safe vars
// (e.g. NODE_ENV, TZ). Values are never collected by default, and
// there is no way to opt in to all values at once.
package fingerprint

import (
	"encoding/json"
	"time"
)

// CurrentFormatVersion is the fingerprint format version written
// by capture. Format 1 fingerprints always serialise the fields
// diff compares (empty values included), so presence in the JSON
// distinguishes "recorded as empty" from "not recorded at all"
// (pre-format fingerprints, which lack format_version).
const CurrentFormatVersion = 1

// Fingerprint is a snapshot of one environment: a laptop or a CI runner.
type Fingerprint struct {
	// FormatVersion is the fingerprint format version (1 for
	// current captures, 0/absent for pre-format fingerprints).
	FormatVersion int `json:"format_version"`

	// CapturedAt is when this fingerprint was taken, in UTC.
	CapturedAt time.Time `json:"captured_at"`

	// GitCommit is the checked-out commit, if this is a git repo.
	GitCommit string `json:"git_commit"`

	// OS is runtime.GOOS, Arch is runtime.GOARCH.
	OS   string `json:"os"`
	Arch string `json:"arch"`

	// Timezone is the local zone name, e.g. Asia/Kolkata or UTC.
	Timezone string `json:"timezone"`
	// Locale is LANG / LC_ALL as reported by the OS, if set.
	Locale string `json:"locale"`

	// Runtimes maps a runtime name ("go", "node", "python") to its version.
	Runtimes map[string]string `json:"runtimes"`

	// EnvNames is the sorted list of environment variable names.
	// Values are never collected.
	EnvNames []string `json:"env_names"`

	// EnvValues holds values for vars the user explicitly opted in
	// to with --include-values (e.g. NODE_ENV, TZ). Empty by default.
	// Never put a secret here — the flag takes a short explicit list.
	EnvValues map[string]string `json:"env_values"`

	// Lockfiles maps a lockfile path to its SHA-256 hash.
	Lockfiles map[string]string `json:"lockfiles"`

	// CaseSensitive reports whether the filesystem distinguishes
	// "README.md" from "readme.md". Nil means unknown (the probe
	// could not run) — diff skips the comparison when either
	// side is unknown instead of guessing.
	CaseSensitive *bool `json:"case_sensitive,omitempty"`

	// CPUCount is runtime.NumCPU() — logical CPUs visible to the process.
	CPUCount int `json:"cpu_count"`
	// MemoryMB is total system memory in MiB, 0 when it cannot be determined.
	MemoryMB int64 `json:"memory_mb"`

	// RunnerImage is the CI runner image, e.g. "ubuntu24/20251123.1".
	// GitHub-hosted runners expose it via the ImageOS / ImageVersion
	// env vars; on a laptop it is empty. GitHub updates runner images
	// regularly — when it changes, the baseline goes stale even if
	// nothing in the repo changed.
	RunnerImage string `json:"runner_image"`

	// OSRelease is the OS distribution release, e.g. "ubuntu 24.04"
	// (from /etc/os-release) or "macos 15.1" (from sw_vers). It
	// distinguishes ubuntu-22.04 from 24.04, which plain GOOS cannot.
	OSRelease string `json:"os_release"`

	// Services maps a service name to its image, e.g.
	// postgres -> "postgres:16", taken from the repo's
	// .github/workflows services: blocks. It records what the
	// workflow asks for, not a live probe of a running server.
	Services map[string]string `json:"services"`

	// ContainerImage is the base image from the repo's Dockerfile
	// (the last FROM line), e.g. "node:20-alpine". Empty when the
	// repo has no Dockerfile.
	ContainerImage string `json:"container_image"`

	// LineEndings is "lf", "crlf", or "mixed", sampled from tracked
	// text files. Empty when the repo is not a git checkout.
	LineEndings string `json:"line_endings"`
	// ExecutableFiles is how many tracked files are executable.
	ExecutableFiles int `json:"executable_files"`
	// Symlinks is how many tracked files are symlinks.
	Symlinks int `json:"symlinks"`

	// LockfilePackages maps a lockfile path to package -> version,
	// e.g. "package-lock.json" -> {"react": "18.2.0"}. The hash in
	// Lockfiles says a lockfile changed; this says which packages.
	LockfilePackages map[string]map[string]string `json:"lockfile_packages"`

	// Tools maps a common CI tool name ("git", "docker", "make")
	// to its version string, e.g. git -> "2.43.0". Only tools
	// present on PATH are recorded. This is a scoped inventory,
	// not a full system-package list — the full list is too big
	// and too noisy, and OS release + runner image cover the
	// common cases.
	Tools map[string]string `json:"tools"`

	// Present records which JSON fields were present when this
	// fingerprint was decoded (or all fields, for a fresh
	// capture). Diff compares a field only when it is present
	// on both sides: absent is not the same as zero. Nil means
	// the fingerprint was built in memory, where map/slice
	// nil-ness carries the same signal. Never serialised.
	Present map[string]bool `json:"-"`
}

// allFieldNames lists every serialised fingerprint field, used
// to mark a fresh capture as having all fields present.
var allFieldNames = []string{
	"format_version", "captured_at", "git_commit", "os", "arch",
	"timezone", "locale", "runtimes", "env_names", "env_values",
	"lockfiles", "case_sensitive", "cpu_count", "memory_mb",
	"runner_image", "os_release", "services", "container_image",
	"line_endings", "executable_files", "symlinks",
	"lockfile_packages", "tools",
}

// allPresent returns a Present map with every field present.
func allPresent() map[string]bool {
	m := make(map[string]bool, len(allFieldNames))
	for _, n := range allFieldNames {
		m[n] = true
	}
	return m
}

// UnmarshalJSON decodes a fingerprint and records which fields
// were present in the JSON, so diff can distinguish an absent
// field (not recorded) from a present-but-empty one.
func (fp *Fingerprint) UnmarshalJSON(data []byte) error {
	type alias Fingerprint
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	*fp = Fingerprint(a)
	fp.Present = make(map[string]bool, len(raw))
	for k := range raw {
		fp.Present[k] = true
	}
	return nil
}

// HasField reports whether the named JSON field was recorded in
// this fingerprint. For in-memory fingerprints (Present nil),
// a nil map/slice field counts as not recorded and scalars
// count as recorded.
func (fp *Fingerprint) HasField(name string) bool {
	if fp == nil {
		return false
	}
	if fp.Present != nil {
		if fp.Present[name] {
			return true
		}
		// A non-zero value cannot come from an absent JSON
		// field, so a field set after decoding counts as
		// recorded.
		return fp.fieldNonZero(name)
	}
	switch name {
	case "runtimes":
		return fp.Runtimes != nil
	case "tools":
		return fp.Tools != nil
	case "services":
		return fp.Services != nil
	case "lockfiles":
		return fp.Lockfiles != nil
	case "env_values":
		return fp.EnvValues != nil
	case "env_names":
		return fp.EnvNames != nil
	case "lockfile_packages":
		return fp.LockfilePackages != nil
	case "case_sensitive":
		return fp.CaseSensitive != nil
	}
	return true
}

// fieldNonZero reports whether the named field holds a
// non-zero value.
func (fp *Fingerprint) fieldNonZero(name string) bool {
	switch name {
	case "format_version":
		return fp.FormatVersion != 0
	case "captured_at":
		return !fp.CapturedAt.IsZero()
	case "git_commit":
		return fp.GitCommit != ""
	case "os":
		return fp.OS != ""
	case "arch":
		return fp.Arch != ""
	case "timezone":
		return fp.Timezone != ""
	case "locale":
		return fp.Locale != ""
	case "runtimes":
		return fp.Runtimes != nil
	case "env_names":
		return fp.EnvNames != nil
	case "env_values":
		return fp.EnvValues != nil
	case "lockfiles":
		return fp.Lockfiles != nil
	case "case_sensitive":
		return fp.CaseSensitive != nil
	case "cpu_count":
		return fp.CPUCount != 0
	case "memory_mb":
		return fp.MemoryMB != 0
	case "runner_image":
		return fp.RunnerImage != ""
	case "os_release":
		return fp.OSRelease != ""
	case "services":
		return fp.Services != nil
	case "container_image":
		return fp.ContainerImage != ""
	case "line_endings":
		return fp.LineEndings != ""
	case "executable_files":
		return fp.ExecutableFiles != 0
	case "symlinks":
		return fp.Symlinks != 0
	case "lockfile_packages":
		return fp.LockfilePackages != nil
	case "tools":
		return fp.Tools != nil
	}
	return false
}

// IsPreFormat reports whether this fingerprint predates format
// versioning (decoded from JSON without format_version >= 1).
// In-memory fingerprints are not pre-format: their fields were
// set deliberately by the caller.
func (fp *Fingerprint) IsPreFormat() bool {
	if fp == nil {
		return false
	}
	return fp.Present != nil && fp.FormatVersion < 1
}

// BoolPtr returns a pointer to b (for CaseSensitive).
func BoolPtr(b bool) *bool { return &b }

// CaseSensitiveValue returns the case-sensitivity value and
// whether it is known.
func (fp *Fingerprint) CaseSensitiveValue() (bool, bool) {
	if fp == nil || fp.CaseSensitive == nil {
		return false, false
	}
	return *fp.CaseSensitive, true
}
