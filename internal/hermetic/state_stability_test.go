package hermetic

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Kit Test 3 (5 Dec 2026) failed miss-miss on a real engine.
// Root cause was kit-side (output redirects inside the tree),
// but the product guarantee it relies on — run-written LocalCI
// state under .localci/ never changes cache inputs — was
// unguarded by a test. Pin it: collecting inputs, writing
// history + a cache entry exactly as a run does, and collecting
// again must yield identical inputs and an identical key.
func TestCollectInputsStableAcrossRunState(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@t.dev",
			"GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@t.dev")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "-A")
	git("commit", "-qm", "init")

	fp := testFP()
	before, err := CollectInputsDetailed(dir, fp, "", []string{"*.go"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !before.Git {
		t.Fatal("expected git-mode collection")
	}
	keyBefore, err := CacheKeyWithEnv("fphash", "unit", []string{"go", "test", "./..."}, false,
		"golang:1.23", before.Inputs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a run's writes: history append, cache entry,
	// last-review + index state.
	stateWrites := map[string]string{
		".localci/history.jsonl":            "{\"job\":\"unit\"}\n",
		".localci/cache/abc123/result.json": "{\"exit_code\":0}\n",
		".localci/cache/abc123/log.txt":     "ok\n",
		".localci/last-review.json":         "{\"findings\":[]}\n",
		".localci/index/index.json":         "{\"symbols\":[]}\n",
	}
	for rel, content := range stateWrites {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	after, err := CollectInputsDetailed(dir, fp, "", []string{"*.go"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Inputs) != len(before.Inputs) {
		t.Fatalf("inputs changed across run state: before %v after %v", before.Inputs, after.Inputs)
	}
	for p, h := range before.Inputs {
		if after.Inputs[p] != h {
			t.Errorf("input %s changed: %s -> %s", p, h, after.Inputs[p])
		}
	}
	for p := range after.Inputs {
		if len(p) >= 9 && p[:9] == ".localci/" {
			t.Errorf("state file leaked into cache inputs: %s", p)
		}
	}
	keyAfter, err := CacheKeyWithEnv("fphash", "unit", []string{"go", "test", "./..."}, false,
		"golang:1.23", after.Inputs, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if keyAfter != keyBefore {
		t.Errorf("cache key changed across run state: %s -> %s", keyBefore, keyAfter)
	}
}
