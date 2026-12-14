package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Stranger first-run friction fixes (v0.15.1): both dead-end
// messages must name the next step, and exit codes must not move.

func TestReviewPositionalArgErrorNamesNextStep(t *testing.T) {
	code, _, errOut := captureOutErr(t, func() int {
		return runReview([]string{"."})
	})
	if code != 2 {
		t.Errorf("review . code=%d, want 2 (stderr %q)", code, errOut)
	}
	for _, want := range []string{"takes no positional arguments", "localci review -dir DIR"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr %q missing %q", errOut, want)
		}
	}
}

func TestReviewCleanTreeExplainsDiffBased(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "init")

	code, out, errOut := captureOutErr(t, func() int {
		return runReview([]string{"-no-model", "-dir", dir})
	})
	if code != 0 {
		t.Errorf("clean-tree review code=%d, want 0 (stderr %q)", code, errOut)
	}
	for _, want := range []string{"no reviewable changes", "-staged", "-base"} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout %q missing %q", out, want)
		}
	}
}
