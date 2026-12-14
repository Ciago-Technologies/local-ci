package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ciago-Technologies/local-ci/internal/hermetic"
)

// silenceStdoutStderr redirects os.Stdout/os.Stderr to
// /dev/null for the duration of a test (runRun writes there).
func silenceStdoutStderr(t *testing.T) {
	t.Helper()
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = devnull, devnull
	t.Cleanup(func() {
		os.Stdout, os.Stderr = oldOut, oldErr
		_ = devnull.Close()
	})
}

func installFakeDocker(t *testing.T, script string) string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return bin
}

func historyCount(t *testing.T, dir string) int {
	t.Helper()
	recs, err := hermetic.LoadHistory(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(recs)
}

func TestRunDryRunWithCacheHitDoesNotRestoreOrRecord(t *testing.T) {
	silenceStdoutStderr(t)
	installFakeDocker(t, "#!/bin/sh\nexit 0\n")
	dir := t.TempDir()
	art := filepath.Join(dir, "out")
	if err := os.MkdirAll(art, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "built.txt"), []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	args := []string{"--dir", dir, "--cache", "--cache-artifacts", "out", "--", "make", "build"}
	if code := runRun(args); code != 0 {
		t.Fatalf("first run code=%d", code)
	}
	if n := historyCount(t, dir); n != 1 {
		t.Fatalf("history after first run: %d", n)
	}
	// Remove the artifact; a dry-run must not restore it, must
	// not record history, and must exit 0.
	if err := os.Remove(filepath.Join(art, "built.txt")); err != nil {
		t.Fatal(err)
	}
	dryArgs := []string{"--dir", dir, "--cache", "--cache-artifacts", "out", "--dry-run", "--", "make", "build"}
	if code := runRun(dryArgs); code != 0 {
		t.Fatalf("dry-run code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(art, "built.txt")); !os.IsNotExist(err) {
		t.Error("dry-run restored artifacts")
	}
	if n := historyCount(t, dir); n != 1 {
		t.Errorf("dry-run recorded history: %d records", n)
	}
	// A real run now hits the cache and restores.
	if code := runRun(args); code != 0 {
		t.Fatalf("hit run code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(art, "built.txt")); err != nil {
		t.Error("cache hit did not restore artifacts")
	}
}

func TestRunInfraFailureNotCached(t *testing.T) {
	silenceStdoutStderr(t)
	installFakeDocker(t, "#!/bin/sh\necho \"Cannot connect to the Docker daemon\" >&2\nexit 125\n")
	dir := t.TempDir()
	code := runRun([]string{"--dir", dir, "--cache", "--", "go", "test", "./..."})
	if code != 2 {
		t.Fatalf("infra failure code=%d, want 2", code)
	}
	infos, err := hermetic.CacheList(filepath.Join(dir, ".localci", "cache"))
	if err != nil || len(infos) != 0 {
		t.Errorf("infra failure was cached: %v %v", infos, err)
	}
	if n := historyCount(t, dir); n != 0 {
		t.Errorf("infra failure recorded history: %d", n)
	}
}

func TestRunCacheHitWithoutArtifactsRunsJob(t *testing.T) {
	silenceStdoutStderr(t)
	installFakeDocker(t, "#!/bin/sh\nexit 0\n")
	dir := t.TempDir()
	// First run without artifacts.
	if code := runRun([]string{"--dir", dir, "--cache", "--", "make", "build"}); code != 0 {
		t.Fatalf("first run code=%d", code)
	}
	// Second run asks for artifacts the entry does not have:
	// warning + treat as miss (the job runs again, recording a
	// fresh — not cached — history entry).
	art := filepath.Join(dir, "out")
	if err := os.MkdirAll(art, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "built.txt"), []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runRun([]string{"--dir", dir, "--cache", "--cache-artifacts", "out", "--", "make", "build"}); code != 0 {
		t.Fatalf("second run code=%d", code)
	}
	recs, err := hermetic.LoadHistory(dir)
	if err != nil || len(recs) != 2 {
		t.Fatalf("history: %d recs %v", len(recs), err)
	}
	if recs[1].Cached {
		t.Error("artifact-less hit was replayed instead of running the job")
	}
}

func TestRunJUnitFreshnessAndQuarantine(t *testing.T) {
	silenceStdoutStderr(t)
	dir := t.TempDir()
	entries := []hermetic.QuarantineEntry{{Name: "TestFlaky", Package: "pkg", Kind: "test", Flips: 3}}
	if err := hermetic.SaveQuarantine(dir, entries); err != nil {
		t.Fatal(err)
	}
	stale := `<testsuite name="s" tests="1" failures="1"><testcase name="TestFlaky" classname="pkg"><failure/></testcase></testsuite>`
	if err := os.WriteFile(filepath.Join(dir, "results.xml"), []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	// Docker exits 1 without writing JUnit: the stale file
	// (only a quarantined failure) must NOT excuse the run.
	installFakeDocker(t, "#!/bin/sh\nexit 1\n")
	code := runRun([]string{"--dir", dir, "--junit", "results.xml", "--quarantine", "--", "pytest"})
	if code != 1 {
		t.Fatalf("stale JUnit excused the run: code=%d, want 1", code)
	}
	// Docker writes a fresh JUnit with the same content: now
	// quarantine legitimately excuses it.
	fresh := "#!/bin/sh\nprintf '%s' '" + stale + "' > \"" + filepath.Join(dir, "results.xml") + "\"\nexit 1\n"
	installFakeDocker(t, fresh)
	code = runRun([]string{"--dir", dir, "--junit", "results.xml", "--quarantine", "--", "pytest"})
	if code != 0 {
		t.Fatalf("fresh quarantined JUnit should exit 0, got %d", code)
	}
}

func TestRunCacheHitQuarantinedOnlyHistory(t *testing.T) {
	silenceStdoutStderr(t)
	dir := t.TempDir()
	entries := []hermetic.QuarantineEntry{{Name: "TestFlaky", Package: "pkg", Kind: "test", Flips: 3}}
	if err := hermetic.SaveQuarantine(dir, entries); err != nil {
		t.Fatal(err)
	}
	jsonOut := `{"Action":"run","Package":"pkg","Test":"TestFlaky"}
{"Action":"fail","Package":"pkg","Test":"TestFlaky","Elapsed":0.1}
{"Action":"fail","Package":"pkg","Elapsed":0.2}
`
	installFakeDocker(t, "#!/bin/sh\ncat <<'EOF'\n"+jsonOut+"EOF\nexit 1\n")
	args := []string{"--dir", dir, "--cache", "--quarantine", "--", "go", "test", "-json", "./..."}
	if code := runRun(args); code != 0 {
		t.Fatalf("quarantined run code=%d, want 0", code)
	}
	recs, _ := hermetic.LoadHistory(dir)
	if len(recs) != 1 || !recs[0].QuarantinedOnly || recs[0].Cached {
		t.Fatalf("fresh record wrong: %+v", recs)
	}
	// Cache hit: history record must carry QuarantinedOnly
	// consistently with the fresh run.
	if code := runRun(args); code != 0 {
		t.Fatalf("hit run code=%d, want 0", code)
	}
	recs, _ = hermetic.LoadHistory(dir)
	if len(recs) != 2 || !recs[1].Cached || !recs[1].QuarantinedOnly {
		t.Fatalf("cache-hit record wrong: %+v", recs)
	}
}

func TestRunRelativeCacheDirResolvesAgainstDir(t *testing.T) {
	silenceStdoutStderr(t)
	installFakeDocker(t, "#!/bin/sh\nexit 0\n")
	dir := t.TempDir()
	if code := runRun([]string{"--dir", dir, "--cache", "--cache-dir", "relcache", "--", "make"}); code != 0 {
		t.Fatalf("run code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "relcache")); err != nil {
		t.Errorf("relative --cache-dir not resolved against --dir: %v", err)
	}
	if _, err := os.Stat("relcache"); err == nil {
		_ = os.RemoveAll("relcache")
		t.Error("relative --cache-dir resolved against cwd")
	}
}

func TestRunGoTestJSONIncompleteBlocksQuarantine(t *testing.T) {
	silenceStdoutStderr(t)
	dir := t.TempDir()
	entries := []hermetic.QuarantineEntry{{Name: "TestFlaky", Package: "pkg", Kind: "test", Flips: 3}}
	if err := hermetic.SaveQuarantine(dir, entries); err != nil {
		t.Fatal(err)
	}
	// Quarantined test fails, but another package fails to
	// build: quarantine must not excuse the run.
	jsonOut := `{"Action":"run","Package":"pkg","Test":"TestFlaky"}
{"Action":"fail","Package":"pkg","Test":"TestFlaky","Elapsed":0.1}
{"Action":"fail","Package":"pkg","Elapsed":0.2}
{"Action":"build-fail","Package":"other"}
{"Action":"fail","Package":"other","Elapsed":0}
`
	installFakeDocker(t, "#!/bin/sh\ncat <<'EOF'\n"+jsonOut+"EOF\nexit 1\n")
	code := runRun([]string{"--dir", dir, "--quarantine", "--", "go", "test", "-json", "./..."})
	if code != 1 {
		t.Fatalf("incomplete evidence excused: code=%d, want 1", code)
	}
	recs, _ := hermetic.LoadHistory(dir)
	if len(recs) != 1 || len(recs[0].Incomplete) == 0 {
		t.Errorf("incompleteness not recorded: %+v", recs)
	}
	if !strings.Contains(strings.Join(recs[0].Incomplete, " "), "build") {
		t.Errorf("incomplete reason unhelpful: %v", recs[0].Incomplete)
	}
}
