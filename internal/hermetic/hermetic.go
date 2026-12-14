// Package hermetic makes LocalCI runs reproducible and
// self-aware: every run is recorded against the exact environment
// fingerprint it ran under, job results are cached by that
// fingerprint, flaky tests are detected from run history and can
// be quarantined, and any failed job can be replayed locally in a
// container matching its recorded environment.
//
// The fingerprint hash (fingerprint.Hash) is the identity that
// ties it together: same environment, same hash — across time,
// hardware, and commits. Env var values are never part of any
// key, cache entry, or history record (names only, as everywhere
// in LocalCI; cache keys hash values without storing them).
package hermetic

import (
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// Test statuses.
const (
	StatusPass = "pass"
	StatusFail = "fail"
	StatusSkip = "skip"
	// StatusIncomplete marks a pseudo-result recording that the
	// test evidence for a run is incomplete (a package failed to
	// build, a test binary panicked, JUnit counts disagreed…).
	// It is not a test outcome: quarantine may never excuse a
	// run whose evidence carries an incomplete marker, and
	// flaky detection ignores markers.
	StatusIncomplete = "incomplete"
)

// TestResult is one test's outcome in one run.
type TestResult struct {
	Name       string `json:"name"`
	Package    string `json:"package,omitempty"`
	Status     string `json:"status"` // pass, fail, skip, or incomplete (marker)
	DurationMS int64  `json:"duration_ms,omitempty"`
	// Cached marks results replayed from Go's test cache
	// ("(cached)" packages). They are real recorded outcomes
	// but not fresh evidence, so flaky detection excludes them.
	Cached bool `json:"cached,omitempty"`
	// Flaky marks a test that both failed and passed within
	// this single run (JUnit flakyFailure, go test -count with
	// mixed iterations). The final Status follows the runner's
	// verdict (any-fail wins for go test), but the mixed
	// outcome is itself flakiness evidence.
	Flaky bool `json:"flaky,omitempty"`
	// Incomplete marks a marker entry (Status ==
	// StatusIncomplete) explaining why this run's test evidence
	// cannot be trusted as complete.
	Incomplete       bool   `json:"incomplete,omitempty"`
	IncompleteReason string `json:"incomplete_reason,omitempty"`
}

// ID is the stable identity of a test across runs.
func (t TestResult) ID() string {
	if t.Package != "" {
		return t.Package + "." + t.Name
	}
	return t.Name
}

// IsMarker reports whether this entry is an incomplete-evidence
// marker rather than a test outcome.
func (t TestResult) IsMarker() bool {
	return t.Incomplete || t.Status == StatusIncomplete
}

// TestEvidence is the parsed per-test outcome of one run plus
// every reason the evidence might be incomplete. Tests includes
// marker entries (IsMarker) mirroring Incomplete, so evidence
// stored in history/cache entries keeps its completeness state.
type TestEvidence struct {
	Tests      []TestResult
	Incomplete []string
}

// Complete reports whether the evidence is complete: no
// incomplete reasons and no marker entries.
func (e TestEvidence) Complete() bool {
	if len(e.Incomplete) > 0 {
		return false
	}
	for _, tr := range e.Tests {
		if tr.IsMarker() {
			return false
		}
	}
	return true
}

// EvidenceFromTests rebuilds evidence from stored test results
// (cache entries, history records), recovering the incomplete
// reasons from marker entries.
func EvidenceFromTests(tests []TestResult) TestEvidence {
	ev := TestEvidence{Tests: tests}
	for _, tr := range tests {
		if tr.IsMarker() {
			reason := tr.IncompleteReason
			if reason == "" {
				reason = "incomplete test evidence (" + tr.ID() + ")"
			}
			ev.Incomplete = append(ev.Incomplete, reason)
		}
	}
	return ev
}

// RunRecord is one line of .localci/history.jsonl: what ran, under
// which environment, and how it ended.
type RunRecord struct {
	Timestamp       time.Time                `json:"timestamp"`
	Job             string                   `json:"job"`
	Command         []string                 `json:"command,omitempty"`
	Script          bool                     `json:"script,omitempty"`
	Image           string                   `json:"image,omitempty"`
	FingerprintHash string                   `json:"fingerprint_hash,omitempty"`
	Fingerprint     *fingerprint.Fingerprint `json:"fingerprint,omitempty"`
	GitCommit       string                   `json:"git_commit,omitempty"`
	ExitCode        int                      `json:"exit_code"`
	DurationMS      int64                    `json:"duration_ms"`
	Tests           []TestResult             `json:"tests,omitempty"`
	// EnvHash identifies the env assignments the run executed
	// with: a hash over NAME=sha256(value) pairs. Values are
	// never stored. Part of the flaky grouping key — the same
	// test under different env values is not the same
	// environment.
	EnvHash string `json:"env_hash,omitempty"`
	// EnvNames lists the env var names passed to the run
	// (names only), so replay can warn that their values were
	// not recorded and must be supplied again.
	EnvNames []string `json:"env_names,omitempty"`
	// Services lists the service entries the run used, as
	// sorted "name=image" strings, so replay can restore them.
	Services []string `json:"services,omitempty"`
	// Dirty reports whether the working tree had uncommitted
	// changes when the run started.
	Dirty bool `json:"dirty,omitempty"`
	// DirtyHash is the hash of the working tree the job read
	// (every tracked and untracked non-ignored file's content
	// hash). Together with GitCommit it identifies the exact
	// code state; part of the flaky grouping key.
	DirtyHash string `json:"dirty_hash,omitempty"`
	// Incomplete lists why this run's test evidence is
	// incomplete, mirroring the marker entries in Tests.
	Incomplete []string `json:"incomplete,omitempty"`
	// Cached marks records served from the job cache. They are
	// kept for visibility but excluded from flaky detection —
	// a cache hit is not fresh evidence about a test.
	Cached bool `json:"cached,omitempty"`
	// QuarantinedOnly marks runs whose only failures were
	// quarantined tests (exit code was reported as 0 to the
	// caller; ExitCode here stays the real one).
	QuarantinedOnly bool `json:"quarantined_only,omitempty"`
}

// Passed reports whether the run exited 0.
func (r RunRecord) Passed() bool { return r.ExitCode == 0 }

// HasIncompleteEvidence reports whether the run's test evidence
// is marked incomplete.
func (r RunRecord) HasIncompleteEvidence() bool {
	if len(r.Incomplete) > 0 {
		return true
	}
	for _, tr := range r.Tests {
		if tr.IsMarker() {
			return true
		}
	}
	return false
}
