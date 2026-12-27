package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ciago-Technologies/local-ci/internal/hermetic"
)

// Finding 9: quarantine is snapshotted before the job runs; a
// job rewriting .localci/quarantine.yaml through the read-write
// mount cannot excuse its own failures.
func TestQuarantineSnapshotBeforeRun(t *testing.T) {
	dir := t.TempDir()
	ev := hermetic.TestEvidence{Tests: []hermetic.TestResult{
		{Name: "TestFlaky", Package: "pkg", Status: hermetic.StatusFail},
	}}
	// Snapshot with an empty quarantine (file absent).
	snap := snapshotQuarantine(dir, true)
	// The "job" now plants a quarantine entry excusing itself.
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hermetic.QuarantinePath(dir),
		[]byte("entries:\n  - name: TestFlaky\n    package: pkg\n    kind: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := applyQuarantineSnapshot(snap, true, 1, ev); code != 1 {
		t.Fatalf("planted quarantine excused the run: code=%d", code)
	}
	// A snapshot taken with the entry present (operator-authored
	// before the run) still excuses.
	snap2 := snapshotQuarantine(dir, true)
	if code := applyQuarantineSnapshot(snap2, true, 1, ev); code != 0 {
		t.Fatalf("pre-run quarantine did not excuse: code=%d", code)
	}
}
