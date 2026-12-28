package main

import "testing"

// Replay: unauthenticated --from-platform bundle must not execute
// without confirmation. Tests run non-terminal, so a bare bundle
// replay refuses (exit 2); --dry-run still previews.
func TestAuditReplayBundleNeedsConfirmation(t *testing.T) {
	t.Setenv("LOCALCI_REPLAY_YES", "0")
	bundle := "internal/hermetic/testdata/platform-bundle-golden.json"
	if code := runReplay([]string{"--from-platform", bundle, "--dir", t.TempDir()}); code != 2 {
		t.Fatalf("bare bundle replay exit = %d, want 2 (refused)", code)
	}
	if code := runReplay([]string{"--from-platform", bundle, "--dir", t.TempDir(), "--dry-run"}); code != 0 {
		t.Fatalf("bundle dry-run exit = %d, want 0", code)
	}
}
