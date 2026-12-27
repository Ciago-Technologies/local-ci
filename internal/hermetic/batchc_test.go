package hermetic

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// --- Cache key: sources, env, services (item 1) ---

func gitInit(t *testing.T, dir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.email", "test@example.com"},
		{"config", "user.name", "Test"},
	} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func TestCacheKeySourceSensitivity(t *testing.T) {
	dir := t.TempDir()
	gitInit(t, dir)
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fp := testFP()
	h, _ := fingerprint.Hash(fp)
	keyFor := func() string {
		res, err := CollectInputsDetailed(dir, fp, "", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.Git {
			t.Fatal("expected git mode inputs")
		}
		k, err := CacheKey(h, "test", []string{"go", "test"}, false, "golang:1.23", res.Inputs)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	k1 := keyFor()
	// Editing a source file busts the key (the critical fix:
	// sources are inputs by default).
	if err := os.WriteFile(src, []byte("package main // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if k2 := keyFor(); k2 == k1 {
		t.Error("source edit did not bust the cache key")
	}
	// A new untracked file busts it too.
	if err := os.WriteFile(filepath.Join(dir, "extra.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	k3 := keyFor()
	if k3 == k1 {
		t.Error("new untracked file did not bust the cache key")
	}
	// LocalCI's own state never busts it.
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".localci", "history.jsonl"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if k4 := keyFor(); k4 != k3 {
		t.Error(".localci state must not affect the cache key")
	}
	// Dirty flag + tree hash track the same state.
	dirty, err := GitDirty(dir, nil, nil)
	if err != nil || !dirty {
		t.Errorf("GitDirty = %v, %v; want true", dirty, err)
	}
}

func TestCacheKeyEnvAndServiceSensitivity(t *testing.T) {
	base, err := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil,
		EnvKeyHashes([]string{"NODE_ENV=production"}), []string{"postgres:16"})
	if err != nil {
		t.Fatal(err)
	}
	changedEnv, _ := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil,
		EnvKeyHashes([]string{"NODE_ENV=staging"}), []string{"postgres:16"})
	if base == changedEnv {
		t.Error("env value change did not bust the cache key")
	}
	changedSvc, _ := CacheKeyWithEnv("fp", "job", []string{"go", "test"}, false, "img", nil,
		EnvKeyHashes([]string{"NODE_ENV=production"}), []string{"postgres:15"})
	if base == changedSvc {
		t.Error("service image change did not bust the cache key")
	}
	// Env hashes never contain the value.
	for _, eh := range EnvKeyHashes([]string{"SECRET=hunter2"}) {
		if strings.Contains(eh, "hunter2") {
			t.Errorf("env key hash leaks the value: %s", eh)
		}
	}
	if EnvHash([]string{"A=1"}) == EnvHash([]string{"A=2"}) {
		t.Error("EnvHash insensitive to value change")
	}
}

func TestCollectInputsGlobDoublestarAndWarnings(t *testing.T) {
	dir := t.TempDir() // not a git repo: fallback + globs
	for _, p := range []string{"src/a.go", "src/sub/b.go", "src/sub/deep/c.txt", "top.go"} {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res, err := CollectInputsDetailed(dir, testFP(), "", []string{"src/**/*.go"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Git {
		t.Error("non-git dir must use fallback inputs")
	}
	foundFallbackWarning := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "not a git repository") {
			foundFallbackWarning = true
		}
	}
	if !foundFallbackWarning {
		t.Errorf("missing loud non-git warning: %v", res.Warnings)
	}
	// ** matches zero segments (src/a.go) and many (src/sub/b.go).
	if _, ok := res.Inputs["src/a.go"]; !ok {
		t.Errorf("src/**/*.go missed src/a.go: %v", res.Inputs)
	}
	if _, ok := res.Inputs["src/sub/b.go"]; !ok {
		t.Errorf("src/**/*.go missed src/sub/b.go: %v", res.Inputs)
	}
	if _, ok := res.Inputs["top.go"]; ok {
		t.Errorf("src/**/*.go must not match top.go: %v", res.Inputs)
	}
	// No-match glob warns.
	res2, err := CollectInputsDetailed(dir, testFP(), "", []string{"nope/*.go"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	warned := false
	for _, w := range res2.Warnings {
		if strings.Contains(w, "matched nothing") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("no-match glob did not warn: %v", res2.Warnings)
	}
	// Directory glob expands recursively with a warning.
	res3, err := CollectInputsDetailed(dir, testFP(), "", []string{"src"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res3.Inputs["src/sub/deep/c.txt"]; !ok {
		t.Errorf("directory glob did not expand recursively: %v", res3.Inputs)
	}
	warned = false
	for _, w := range res3.Warnings {
		if strings.Contains(w, "expanded recursively") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("directory glob did not warn: %v", res3.Warnings)
	}
}

func TestCollectInputsWorkflowKeyNormalised(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows", "ci.yml")
	if err := os.MkdirAll(filepath.Dir(wf), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wf, []byte("name: ci\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Absolute workflow path in, relative slash key out.
	res, err := CollectInputsDetailed(dir, testFP(), wf, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := res.Inputs[".github/workflows/ci.yml"]; !ok {
		t.Errorf("workflow key not normalised to relative slash path: %v", res.Inputs)
	}
}

// --- Cache robustness (item 3) ---

func TestCacheAtomicPutAndCorruptAsMiss(t *testing.T) {
	cacheDir := t.TempDir()
	entry := CacheEntry{Key: "abc123", Job: "test", ExitCode: 0, CreatedAt: time.Now().UTC()}
	if err := CachePut(cacheDir, entry, "log", ""); err != nil {
		t.Fatal(err)
	}
	// No temp dirs left behind.
	dirs, _ := os.ReadDir(cacheDir)
	for _, d := range dirs {
		if strings.HasPrefix(d.Name(), ".tmp-") || strings.HasPrefix(d.Name(), ".old-") {
			t.Errorf("temp dir left behind: %s", d.Name())
		}
	}
	corrupt := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(cacheDir, "abc123", "result.json"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, found, err := CacheGet(cacheDir, "abc123"); err != nil || found {
			t.Errorf("%s: corrupt entry must be a miss, got found=%v err=%v", name, found, err)
		}
		// CacheList surfaces it as corrupt.
		infos, err := CacheList(cacheDir)
		if err != nil || len(infos) != 1 || !infos[0].Corrupt {
			t.Errorf("%s: list should surface corrupt entry: %v %v", name, infos, err)
		}
	}
	corrupt("bad json", "{not json")
	corrupt("empty object", "{}")
	corrupt("null", "null")
	keyMismatch, _ := json.Marshal(CacheEntry{Key: "other", CreatedAt: time.Now().UTC()})
	corrupt("key mismatch", string(keyMismatch))
	zeroTime, _ := json.Marshal(CacheEntry{Key: "abc123"})
	corrupt("zero created_at", string(zeroTime))
	// A fresh put overwrites the corrupt entry.
	if err := CachePut(cacheDir, entry, "log2", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, found, err := CacheGet(cacheDir, "abc123"); err != nil || !found {
		t.Errorf("put over corrupt entry should hit: found=%v err=%v", found, err)
	}
}

func TestCachePruneCorruptAndParseAge(t *testing.T) {
	cacheDir := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	old := CacheEntry{Key: "old111", Job: "a", CreatedAt: now.Add(-40 * 24 * time.Hour)}
	fresh := CacheEntry{Key: "new222", Job: "b", CreatedAt: now}
	for _, e := range []CacheEntry{old, fresh} {
		if err := CachePut(cacheDir, e, "log", ""); err != nil {
			t.Fatal(err)
		}
	}
	// A corrupt partial dir.
	if err := os.MkdirAll(filepath.Join(cacheDir, "broken9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "broken9", "log.txt"), []byte("partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	removed, err := CachePrune(cacheDir, 30*24*time.Hour, now)
	if err != nil || removed != 2 {
		t.Fatalf("prune removed=%d err=%v, want 2 (old + corrupt)", removed, err)
	}
	if _, _, found, _ := CacheGet(cacheDir, "new222"); !found {
		t.Error("fresh entry pruned")
	}
	// Age 0 prunes all.
	removed, err = CachePrune(cacheDir, 0, now)
	if err != nil || removed != 1 {
		t.Fatalf("prune-all removed=%d err=%v, want 1", removed, err)
	}

	for _, bad := range []string{"-5d", "-12h", "-1w", "999999999d", "20000w"} {
		if _, err := ParseAge(bad); err == nil {
			t.Errorf("ParseAge(%q) should fail", bad)
		}
	}
	if d, err := ParseAge("0d"); err != nil || d != 0 {
		t.Errorf("ParseAge(0d) = %v, %v; want 0 (all)", d, err)
	}
	if d, err := ParseAge("106751d"); err != nil || d <= 0 {
		t.Errorf("ParseAge(106751d) = %v, %v; want valid max", d, err)
	}
}

func TestCacheArtifactsManifestRestore(t *testing.T) {
	cacheDir := t.TempDir()
	artA := t.TempDir()
	if err := os.WriteFile(filepath.Join(artA, "x.txt"), []byte("a-x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artA, "y.txt"), []byte("a-y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(artA, "x.txt"), filepath.Join(artA, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	entryA := CacheEntry{Key: "aaa111", Job: "build", CreatedAt: time.Now().UTC()}
	skipped, err := CachePutWithReport(cacheDir, entryA, "log", artA)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 1 || skipped[0] != "link.txt" {
		t.Errorf("symlink artifact should be recorded skipped: %v", skipped)
	}
	gotA, _, found, _ := CacheGet(cacheDir, "aaa111")
	if !found || !EntryHasArtifacts(cacheDir, gotA) {
		t.Fatal("entry A should have artifacts")
	}
	dest := t.TempDir()
	if ok, err := CacheRestoreArtifacts(cacheDir, "aaa111", dest); err != nil || !ok {
		t.Fatalf("restore A: %v %v", ok, err)
	}
	// Entry B has only x.txt; restoring it must remove y.txt
	// (clean manifest restore) and update x.txt.
	artB := t.TempDir()
	if err := os.WriteFile(filepath.Join(artB, "x.txt"), []byte("b-x"), 0o644); err != nil {
		t.Fatal(err)
	}
	entryB := CacheEntry{Key: "bbb222", Job: "build", CreatedAt: time.Now().UTC()}
	if err := CachePut(cacheDir, entryB, "log", artB); err != nil {
		t.Fatal(err)
	}
	if ok, err := CacheRestoreArtifacts(cacheDir, "bbb222", dest); err != nil || !ok {
		t.Fatalf("restore B: %v %v", ok, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dest, "x.txt")); string(data) != "b-x" {
		t.Errorf("x.txt not updated: %q", data)
	}
	if _, err := os.Stat(filepath.Join(dest, "y.txt")); !os.IsNotExist(err) {
		t.Error("stale y.txt survived manifest restore")
	}
	// An unrelated file in dest is left alone.
	if err := os.WriteFile(filepath.Join(dest, "mine.txt"), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CacheRestoreArtifacts(cacheDir, "aaa111", dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dest, "mine.txt")); err != nil {
		t.Error("unrelated dest file removed by restore")
	}
	// Nonexistent artifacts dir is an error, not silent success.
	if err := CachePut(cacheDir, CacheEntry{Key: "ccc333", CreatedAt: time.Now().UTC()}, "log", filepath.Join(cacheDir, "nope")); err == nil {
		t.Error("CachePut with nonexistent artifacts dir should error")
	}
	// Entry without artifacts reports none.
	if err := CachePut(cacheDir, CacheEntry{Key: "ddd444", CreatedAt: time.Now().UTC()}, "log", ""); err != nil {
		t.Fatal(err)
	}
	gotD, _, _, _ := CacheGet(cacheDir, "ddd444")
	if EntryHasArtifacts(cacheDir, gotD) {
		t.Error("plain entry reported artifacts")
	}
	if ok, err := CacheRestoreArtifacts(cacheDir, "ddd444", t.TempDir()); err != nil || ok {
		t.Errorf("restore of artifact-less entry: ok=%v err=%v", ok, err)
	}
}

func TestCacheLogCapAndOutputBuffer(t *testing.T) {
	cacheDir := t.TempDir()
	big := strings.Repeat("x", MaxCacheLogBytes+1024)
	entry := CacheEntry{Key: "log111", Job: "j", CreatedAt: time.Now().UTC()}
	if err := CachePut(cacheDir, entry, big, ""); err != nil {
		t.Fatal(err)
	}
	_, log, found, _ := CacheGet(cacheDir, "log111")
	if !found || !strings.Contains(log, "log truncated") {
		t.Errorf("stored log missing truncation marker (found=%v len=%d)", found, len(log))
	}
	if len(log) > MaxCacheLogBytes+200 {
		t.Errorf("stored log too large: %d", len(log))
	}
	buf := NewOutputBuffer(16)
	_, _ = buf.Write([]byte(strings.Repeat("a", 100)))
	if len(buf.String()) != 16 || buf.Total() != 100 || !buf.Truncated() || buf.SpillNote() == "" {
		t.Errorf("output buffer cap wrong: len=%d total=%d trunc=%v", len(buf.String()), buf.Total(), buf.Truncated())
	}
}

// --- Quarantine completeness (item 2) ---

func quarantineEntries() []QuarantineEntry {
	return []QuarantineEntry{{Name: "TestFlaky", Package: "pkg", Kind: "test", Flips: 3}}
}

func TestQuarantineCompletenessGoJSON(t *testing.T) {
	entries := quarantineEntries()
	// Build failure in another package: the quarantined fail
	// is visible, but evidence is incomplete — no excuse.
	buildFail := `{"Action":"run","Package":"pkg","Test":"TestFlaky"}
{"Action":"fail","Package":"pkg","Test":"TestFlaky","Elapsed":0.1}
{"Action":"fail","Package":"pkg","Elapsed":0.2}
{"Action":"build-fail","Package":"other"}
{"Action":"fail","Package":"other","Elapsed":0}
`
	ev := ParseGoTestJSONEvidence(strings.NewReader(buildFail))
	if ev.Complete() {
		t.Fatalf("build-fail evidence should be incomplete: %+v", ev)
	}
	if only, _, _ := EvaluateQuarantineEvidence(ev, entries); only {
		t.Error("quarantine excused a run with a build failure")
	}
	// Panic: test starts, binary panics, package fails.
	panicOut := `{"Action":"run","Package":"pkg","Test":"TestFlaky"}
{"Action":"output","Package":"pkg","Test":"TestFlaky","Output":"panic: boom\n"}
{"Action":"fail","Package":"pkg","Elapsed":0.1}
`
	ev = ParseGoTestJSONEvidence(strings.NewReader(panicOut))
	if ev.Complete() {
		t.Error("panic evidence should be incomplete")
	}
	if only, _, _ := EvaluateQuarantineEvidence(ev, entries); only {
		t.Error("quarantine excused a panicked run")
	}
	// Package fail with no failing test.
	pkgFail := `{"Action":"run","Package":"pkg","Test":"TestOK"}
{"Action":"pass","Package":"pkg","Test":"TestOK","Elapsed":0.1}
{"Action":"fail","Package":"pkg","Elapsed":0.2}
`
	ev = ParseGoTestJSONEvidence(strings.NewReader(pkgFail))
	if ev.Complete() {
		t.Error("package fail without test failures should be incomplete")
	}
	// Complete evidence with only the quarantined failure: excused.
	clean := `{"Action":"run","Package":"pkg","Test":"TestFlaky"}
{"Action":"fail","Package":"pkg","Test":"TestFlaky","Elapsed":0.1}
{"Action":"fail","Package":"pkg","Elapsed":0.2}
`
	ev = ParseGoTestJSONEvidence(strings.NewReader(clean))
	if !ev.Complete() {
		t.Fatalf("clean evidence marked incomplete: %v", ev.Incomplete)
	}
	if only, q, _ := EvaluateQuarantineEvidence(ev, entries); !only || len(q) != 1 {
		t.Error("complete quarantine-only evidence should be excused")
	}
	// Cached package results are marked Cached.
	cached := `{"Action":"run","Package":"pkg","Test":"TestOK"}
{"Action":"pass","Package":"pkg","Test":"TestOK","Elapsed":0}
{"Action":"output","Package":"pkg","Output":"ok  \tpkg\t(cached)\n"}
{"Action":"pass","Package":"pkg","Elapsed":0}
`
	ev = ParseGoTestJSONEvidence(strings.NewReader(cached))
	if len(ev.Tests) != 1 || !ev.Tests[0].Cached {
		t.Errorf("cached package test not marked Cached: %+v", ev.Tests)
	}
	// Oversized line → incomplete, not silent loss.
	big := strings.Repeat("x", maxTestLineBytes+10) + "\n" + clean
	ev = ParseGoTestJSONEvidence(strings.NewReader(big))
	if ev.Complete() {
		t.Error("oversized line should mark evidence incomplete")
	}
	// Read error → incomplete.
	ev = ParseGoTestJSONEvidence(&failingReader{})
	if ev.Complete() {
		t.Error("read error should mark evidence incomplete")
	}
}

type failingReader struct{}

func (f *failingReader) Read(p []byte) (int, error) {
	return 0, errors.New("boom")
}

var _ io.Reader = &failingReader{}

func TestLooksLikeGoTestJSONTokens(t *testing.T) {
	cases := []struct {
		cmd    []string
		script bool
		want   bool
	}{
		{[]string{"go", "test", "-json", "./..."}, false, true},
		{[]string{"go", "test", "./...", "-json"}, false, true},
		{[]string{"go", "test", "-json=false"}, false, false},
		{[]string{"go", "test", "-jsonfile"}, false, false},
		{[]string{"go", "test"}, false, false},
		{[]string{"gotestsum", "--", "go", "test"}, false, false},
		{[]string{"go", "test", "-json", "-args", "-json=false"}, false, true},
		{[]string{"go test -json ./... && echo done"}, true, true},
		{[]string{"echo go test -json=false"}, true, false},
		{[]string{"make test # go test -json"}, true, true}, // heuristic: tokens present
	}
	for _, c := range cases {
		if got := LooksLikeGoTestJSON(c.cmd, c.script); got != c.want {
			t.Errorf("LooksLikeGoTestJSON(%v, script=%v) = %v, want %v", c.cmd, c.script, got, c.want)
		}
	}
}

func TestJUnitCompleteness(t *testing.T) {
	// Empty testsuites is valid, complete evidence.
	ev, err := ParseJUnitEvidence([]byte(`<testsuites tests="0"></testsuites>`))
	if err != nil || len(ev.Tests) != 0 || !ev.Complete() {
		t.Errorf("empty testsuites: ev=%+v err=%v", ev, err)
	}
	// Bad time → 0, not a file failure. flakyFailure → pass+Flaky.
	// Duplicate testcases dedupe last-wins. Suite name is the
	// package fallback.
	xmlData := `<testsuites><testsuite name="suiteA" tests="3" failures="0" errors="0">
<testcase name="test_bad_time" time="abc"/>
<testcase name="test_flaky" classname="pkg.Mod"><flakyFailure message="x"/></testcase>
<testcase name="test_dup" classname="pkg.Mod"><failure/></testcase>
<testcase name="test_dup" classname="pkg.Mod"/>
</testsuite></testsuites>`
	ev, err = ParseJUnitEvidence([]byte(xmlData))
	if err != nil {
		t.Fatal(err)
	}
	// Declared tests=3 vs 4 raw cases → incomplete (counts are
	// compared pre-dedupe), so use a matching-count variant
	// for the outcome assertions.
	if ev.Complete() {
		t.Error("count mismatch (tests=3, 4 cases) should be incomplete")
	}
	xmlData = `<testsuites><testsuite name="suiteA" tests="4" failures="1" errors="0">
<testcase name="test_bad_time" time="abc"/>
<testcase name="test_flaky" classname="pkg.Mod"><flakyFailure message="x"/></testcase>
<testcase name="test_dup" classname="pkg.Mod"><failure/></testcase>
<testcase name="test_dup" classname="pkg.Mod"/>
</testsuite></testsuites>`
	ev, err = ParseJUnitEvidence([]byte(xmlData))
	if err != nil || !ev.Complete() {
		t.Fatalf("matching counts should be complete: %+v %v", ev.Incomplete, err)
	}
	byName := map[string]TestResult{}
	for _, tr := range ev.Tests {
		byName[tr.Name] = tr
	}
	if len(ev.Tests) != 3 {
		t.Errorf("dedupe failed: %v", ev.Tests)
	}
	if byName["test_bad_time"].DurationMS != 0 || byName["test_bad_time"].Package != "suiteA" {
		t.Errorf("bad time / suite fallback wrong: %+v", byName["test_bad_time"])
	}
	if byName["test_flaky"].Status != StatusPass || !byName["test_flaky"].Flaky {
		t.Errorf("flakyFailure should be pass+Flaky: %+v", byName["test_flaky"])
	}
	if byName["test_dup"].Status != StatusFail || !byName["test_dup"].Flaky {
		t.Errorf("duplicate should dedupe any-fail-wins (fail+flaky): %+v", byName["test_dup"])
	}
	// Suite-level error with no cases → incomplete.
	ev, err = ParseJUnitEvidence([]byte(`<testsuite name="s" tests="0"><error message="collection failed"/></testsuite>`))
	if err != nil || ev.Complete() {
		t.Errorf("suite-level error should be incomplete: %+v %v", ev, err)
	}
	// Failures count mismatch → incomplete, and quarantine
	// cannot excuse on it.
	mismatch := `<testsuite name="s" tests="1" failures="0"><testcase name="TestFlaky" classname="pkg"><failure/></testcase></testsuite>`
	ev, err = ParseJUnitEvidence([]byte(mismatch))
	if err != nil || ev.Complete() {
		t.Fatalf("failures mismatch should be incomplete: %+v %v", ev, err)
	}
	if only, _, _ := EvaluateQuarantineEvidence(ev, quarantineEntries()); only {
		t.Error("quarantine excused count-mismatched evidence")
	}
}

func TestJUnitFreshness(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "results.xml")
	jf := PrepareJUnitFile(path)
	if fresh, _ := jf.Check(); fresh {
		t.Error("missing JUnit file reported fresh")
	}
	if err := os.WriteFile(path, []byte("<testsuites/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := jf.Check(); !fresh {
		t.Error("newly written JUnit file not fresh")
	}
	// Pre-existing file: Prepare deletes it; recreating with
	// identical mtime+size reads as stale.
	info, _ := os.Stat(path)
	jf = PrepareJUnitFile(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("PrepareJUnitFile should delete the stale file")
	}
	if err := os.WriteFile(path, []byte("<testsuites/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if fresh, why := jf.Check(); fresh || why == "" {
		t.Errorf("identical mtime+size should be stale: fresh=%v why=%q", fresh, why)
	}
}

// --- Flaky grouping soundness (item 4) ---

func recAt(i int, job string, exit int, status string) RunRecord {
	base := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	return RunRecord{
		Timestamp: base.Add(time.Duration(i) * time.Hour),
		Job:       job, ExitCode: exit,
		FingerprintHash: "fp1", GitCommit: "c1", Image: "img:1",
		Command: []string{"go", "test"},
		Tests:   []TestResult{{Name: "TestX", Package: "pkg", Status: status}},
	}
}

func testEntries(entries []FlakyEntry) []FlakyEntry {
	var out []FlakyEntry
	for _, e := range entries {
		if e.Kind == "test" {
			out = append(out, e)
		}
	}
	return out
}

func TestFlakyGroupingSplits(t *testing.T) {
	// Image split: pass under img:1, fail under img:2 — not flaky.
	a := recAt(0, "test", 0, StatusPass)
	b := recAt(1, "test", 1, StatusFail)
	b.Image = "img:2"
	if got := testEntries(DetectFlaky([]RunRecord{a, b}, 20)); len(got) != 0 {
		t.Errorf("image split pooled into flaky: %v", got)
	}
	// Env split.
	b = recAt(1, "test", 1, StatusFail)
	b.EnvHash = "env2"
	if got := testEntries(DetectFlaky([]RunRecord{a, b}, 20)); len(got) != 0 {
		t.Errorf("env split pooled into flaky: %v", got)
	}
	// Dirty-tree split.
	b = recAt(1, "test", 1, StatusFail)
	b.DirtyHash = "tree2"
	if got := testEntries(DetectFlaky([]RunRecord{a, b}, 20)); len(got) != 0 {
		t.Errorf("dirty-tree split pooled into flaky: %v", got)
	}
	// Command split.
	b = recAt(1, "test", 1, StatusFail)
	b.Command = []string{"go", "test", "-race"}
	if got := testEntries(DetectFlaky([]RunRecord{a, b}, 20)); len(got) != 0 {
		t.Errorf("command split pooled into flaky: %v", got)
	}
	// Empty commit: excluded with a warning, never pooled.
	a2 := recAt(0, "test", 0, StatusPass)
	b2 := recAt(1, "test", 1, StatusFail)
	a2.GitCommit, b2.GitCommit = "", ""
	entries, warnings := DetectFlakyDetailed([]RunRecord{a2, b2}, 20)
	if len(testEntries(entries)) != 0 {
		t.Errorf("empty-commit runs pooled: %v", entries)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "excluded") {
		t.Errorf("empty-commit exclusion not warned: %v", warnings)
	}
	// Incomplete run's test outcomes are not evidence.
	inc := recAt(1, "test", 1, StatusFail)
	inc.Incomplete = []string{"package panicked"}
	recs := []RunRecord{recAt(0, "test", 0, StatusPass), inc, recAt(2, "test", 0, StatusPass)}
	if got := testEntries(DetectFlaky(recs, 20)); len(got) != 0 {
		t.Errorf("incomplete run counted as flaky evidence: %v", got)
	}
	// Cached test results are not evidence.
	cachedRec := recAt(1, "test", 1, StatusFail)
	cachedRec.Tests[0].Cached = true
	recs = []RunRecord{recAt(0, "test", 0, StatusPass), cachedRec, recAt(2, "test", 0, StatusPass)}
	if got := testEntries(DetectFlaky(recs, 20)); len(got) != 0 {
		t.Errorf("cached test counted as flaky evidence: %v", got)
	}
	// Within-run fail-then-pass is flaky evidence by itself.
	flakyRec := recAt(0, "test", 0, StatusPass)
	flakyRec.Tests[0].Flaky = true
	got := testEntries(DetectFlaky([]RunRecord{flakyRec}, 20))
	if len(got) != 1 || got[0].Flips < 1 {
		t.Errorf("within-run flaky evidence missed: %v", got)
	}
}

func TestFlakyWindowBoundaryAndPerJob(t *testing.T) {
	// Boundary: [pass, fail, pass] with window 2 — the
	// pre-window pass makes fail a flip, so flips=2.
	recs := []RunRecord{
		recAt(0, "test", 0, StatusPass),
		recAt(1, "test", 1, StatusFail),
		recAt(2, "test", 0, StatusPass),
	}
	got := testEntries(DetectFlaky(recs, 2))
	if len(got) != 1 || got[0].Flips != 2 {
		t.Fatalf("window boundary flip not counted: %v", got)
	}
	// Per-job window: job B's runs sit after job A's; a global
	// window of 2 would see only B. Per-job windows see both.
	var recs2 []RunRecord
	for i, s := range []string{StatusPass, StatusFail, StatusPass, StatusFail} {
		r := recAt(i, "jobA", map[string]int{StatusPass: 0, StatusFail: 1}[s], s)
		r.Tests[0].Name = "TestA"
		recs2 = append(recs2, r)
	}
	for i, s := range []string{StatusPass, StatusFail} {
		r := recAt(10+i, "jobB", map[string]int{StatusPass: 0, StatusFail: 1}[s], s)
		r.Tests[0].Name = "TestB"
		recs2 = append(recs2, r)
	}
	got = testEntries(DetectFlaky(recs2, 2))
	names := map[string]bool{}
	for _, e := range got {
		names[e.Name] = true
	}
	if !names["TestA"] || !names["TestB"] {
		t.Errorf("per-job window missed a job: %v", got)
	}
}

func TestMergeQuarantinePerGroupMinFlips(t *testing.T) {
	mk := func(commit string, flips int) FlakyEntry {
		return FlakyEntry{Kind: "test", Name: "TestX", Package: "pkg",
			FingerprintHash: "fp1", GitCommit: commit, Flips: flips,
			Passes: 1, Fails: 1, FirstSeen: time.Now(), LastSeen: time.Now()}
	}
	// Two groups with 1 flip each: aggregate 2, but no single
	// group reaches minFlips=2 — must not quarantine.
	merged := MergeQuarantine(nil, []FlakyEntry{mk("c1", 1), mk("c2", 1)}, 2)
	if len(merged) != 0 {
		t.Errorf("per-group minFlips violated: %v", merged)
	}
	// One group at threshold qualifies; stored flips aggregate.
	merged = MergeQuarantine(nil, []FlakyEntry{mk("c1", 2), mk("c2", 1)}, 2)
	if len(merged) != 1 || merged[0].Flips != 3 {
		t.Errorf("qualifying group not quarantined with aggregate flips: %v", merged)
	}
	// Job detections never quarantine.
	job := mk("c1", 9)
	job.Kind = "job"
	job.Name = "test"
	if merged := MergeQuarantine(nil, []FlakyEntry{job}, 1); len(merged) != 0 {
		t.Errorf("job entry quarantined: %v", merged)
	}
	// Name-only entries match only package-less tests.
	entries := []QuarantineEntry{{Name: "TestX", Kind: "test"}}
	if IsQuarantined(entries, TestResult{Name: "TestX", Package: "pkg", Status: StatusFail}) {
		t.Error("package-less entry matched a packaged test")
	}
	if !IsQuarantined(entries, TestResult{Name: "TestX", Status: StatusFail}) {
		t.Error("package-less entry should match package-less test")
	}
	// FormatFlaky notes legacy job entries as ignored.
	out := FormatFlaky(nil, []QuarantineEntry{{Name: "test", Kind: "job", Flips: 2}}, nil)
	if !strings.Contains(out, "ignored") || strings.Contains(out, "Quarantined (1)") {
		t.Errorf("job quarantine entry mishandled in report:\n%s", out)
	}
}

func TestQuarantineValidation(t *testing.T) {
	dir := t.TempDir()
	entries := []QuarantineEntry{
		{Name: "TestX", Package: "pkg", Kind: "test", Flips: 2},
		{Name: "somejob", Kind: "job", Flips: 5},
	}
	if err := SaveQuarantine(dir, entries); err != nil {
		t.Fatal(err)
	}
	got, warnings, err := LoadQuarantineDetailed(dir)
	if err != nil || len(got) != 1 || got[0].Kind != "test" {
		t.Errorf("job entry written back: %v %v", got, err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if err := SaveQuarantine(dir, []QuarantineEntry{{Kind: "test"}}); err == nil {
		t.Error("empty-name entry saved")
	}
	// Hand-written file with legacy/invalid entries.
	raw := "entries:\n  - name: oldjob\n    kind: job\n    flips: 1\n  - name: TestY\n    kind: test\n    flips: 2\n  - name: \"\"\n    kind: test\n    flips: 1\n  - name: TestZ\n    kind: banana\n    flips: 1\n"
	if err := os.WriteFile(QuarantinePath(dir), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	got, warnings, err = LoadQuarantineDetailed(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) < 3 {
		t.Errorf("expected warnings for job/empty/unknown entries: %v", warnings)
	}
	names := map[string]bool{}
	for _, e := range got {
		names[e.Name] = true
	}
	if !names["TestY"] || names["TestZ"] {
		t.Errorf("validation kept wrong entries: %v", got)
	}
}

func TestStablePassingRecencyAndGroupScope(t *testing.T) {
	entries := []QuarantineEntry{{Name: "TestX", Package: "pkg", Kind: "test", Flips: 2}}
	// Fixed in group c1, then 25 runs of other tests push its
	// appearances out of the job's last 20 — not a candidate.
	var recs []RunRecord
	for i, s := range []string{StatusFail, StatusPass, StatusPass, StatusPass} {
		recs = append(recs, recAt(i, "test", 0, s))
	}
	for i := 0; i < 25; i++ {
		r := recAt(10+i, "test", 0, StatusPass)
		r.Tests = []TestResult{{Name: "TestOther", Package: "pkg", Status: StatusPass}}
		recs = append(recs, r)
	}
	if c := StablePassingCandidates(recs, entries, 3); len(c) != 0 {
		t.Errorf("stale appearances flagged candidate: %v", c)
	}
	// Group scope: fail was in c1, stable passes in c2 (latest
	// group never failed) — not a candidate.
	var recs2 []RunRecord
	recs2 = append(recs2, recAt(0, "test", 1, StatusFail))
	for i := 1; i <= 3; i++ {
		r := recAt(i, "test", 0, StatusPass)
		r.GitCommit = "c2"
		recs2 = append(recs2, r)
	}
	if c := StablePassingCandidates(recs2, entries, 3); len(c) != 0 {
		t.Errorf("cross-group stability flagged candidate: %v", c)
	}
	// Same group fail-then-stable: candidate.
	var recs3 []RunRecord
	for i, s := range []string{StatusFail, StatusPass, StatusPass, StatusPass} {
		recs3 = append(recs3, recAt(i, "test", 0, s))
	}
	if c := StablePassingCandidates(recs3, entries, 3); len(c) != 1 {
		t.Errorf("same-group fixed test not candidate: %v", c)
	}
	// A fail-then-pass rerun breaks stability.
	recs3[3].Tests[0].Flaky = true
	if c := StablePassingCandidates(recs3, entries, 3); len(c) != 0 {
		t.Errorf("flaky pass counted as stable: %v", c)
	}
}

// --- History robustness (item 5) ---

func TestHistoryRobustness(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Truncated tail (no newline): append repairs it.
	if err := os.WriteFile(HistoryPath(dir), []byte("{partial"), 0o644); err != nil {
		t.Fatal(err)
	}
	rec := recAt(5, "test", 1, StatusFail)
	rec.Fingerprint = &fingerprint.Fingerprint{
		OS: "linux", LockfilePackages: map[string]map[string]string{"go.sum": {"x": "1"}},
	}
	if err := AppendHistory(dir, rec); err != nil {
		t.Fatal(err)
	}
	recs, warnings, err := LoadHistoryDetailed(dir)
	if err != nil || len(recs) != 1 {
		t.Fatalf("after tail repair: %d recs, err %v", len(recs), err)
	}
	if len(warnings) == 0 || !strings.Contains(warnings[0], "corrupt") {
		t.Errorf("corrupt line not counted: %v", warnings)
	}
	if recs[0].Fingerprint == nil || recs[0].Fingerprint.LockfilePackages != nil {
		t.Errorf("stored fingerprint not trimmed: %+v", recs[0].Fingerprint)
	}
	// {} records and oversized lines are skipped + counted;
	// records sort by timestamp.
	older := recAt(1, "test", 0, StatusPass)
	data, _ := json.Marshal(older)
	var b strings.Builder
	b.WriteString("{}\n")
	b.WriteString(strings.Repeat("y", maxHistoryLineBytes+10) + "\n")
	b.Write(data)
	b.WriteString("\n")
	f, _ := os.OpenFile(HistoryPath(dir), os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString(b.String())
	_ = f.Close()
	recs, warnings, err = LoadHistoryDetailed(dir)
	if err != nil || len(recs) != 2 {
		t.Fatalf("load with junk lines: %d recs err %v", len(recs), err)
	}
	if !recs[0].Timestamp.Before(recs[1].Timestamp) {
		t.Error("records not sorted by timestamp")
	}
	joined := strings.Join(warnings, " ")
	if !strings.Contains(joined, "oversized") || !strings.Contains(joined, "empty") {
		t.Errorf("skip counts not surfaced: %v", warnings)
	}
}

// --- Replay fidelity (item 7) ---

func TestReplayRecordedImagePreferred(t *testing.T) {
	fp := &fingerprint.Fingerprint{Runtimes: map[string]string{"go": "1.23.4", "node": "20.11.0"}}
	rec := &RunRecord{Image: "golang:1.22"}
	img, warnings := ReplayImageForRecord(rec, fp, []string{"go", "test"}, false)
	if img != "golang:1.22" {
		t.Errorf("recorded image not preferred: %s", img)
	}
	joined := strings.Join(warnings, " ")
	if !strings.Contains(joined, "recorded image") || !strings.Contains(joined, "node") {
		t.Errorf("variant/dropped-runtime warnings missing: %v", warnings)
	}
	img, warnings = ReplayImageForRecord(&RunRecord{}, fp, []string{"go", "test"}, false)
	if img != "golang:1.23" || !strings.Contains(strings.Join(warnings, " "), "no image recorded") {
		t.Errorf("fallback warning missing: %s %v", img, warnings)
	}
}

func TestReplayJavaLegacyAndWrappers(t *testing.T) {
	cases := []struct {
		runtimes map[string]string
		command  []string
		want     string
	}{
		{map[string]string{"java": "1.8.0_402"}, []string{"mvn", "test"}, "eclipse-temurin:8"},
		{map[string]string{"java": "17.0.9"}, []string{"./mvnw", "test"}, "eclipse-temurin:17"},
		{map[string]string{"java": "21.0.1"}, []string{"./gradlew", "test"}, "eclipse-temurin:21"},
		{map[string]string{"go": "1.23.4"}, []string{"gotestsum", "--", "go", "test"}, "golang:1.23"},
	}
	for _, c := range cases {
		fp := &fingerprint.Fingerprint{Runtimes: c.runtimes}
		img, _ := ReplayImage(fp, c.command, false)
		if img != c.want {
			t.Errorf("cmd %v: got %s want %s", c.command, img, c.want)
		}
	}
}

func TestReplayEnvAndSelection(t *testing.T) {
	env, warnings := ReplayEnvWithWarnings(&fingerprint.Fingerprint{Timezone: "Local"})
	for _, e := range env {
		if strings.HasPrefix(e, "TZ=") {
			t.Errorf("TZ=Local emitted: %v", env)
		}
	}
	if len(warnings) == 0 {
		t.Error("Local timezone not warned")
	}
	env, _ = ReplayEnvWithWarnings(&fingerprint.Fingerprint{Timezone: "Asia/Kolkata", Locale: "en_US.UTF-8"})
	if len(env) != 2 || env[0] != "TZ=Asia/Kolkata" {
		t.Errorf("replay env wrong: %v", env)
	}
	// Selection skips cached and quarantine-excused failures.
	recs := []RunRecord{
		{Job: "a", ExitCode: 1},
		{Job: "a", ExitCode: 1, Cached: true},
		{Job: "a", ExitCode: 1, QuarantinedOnly: true},
	}
	rec, ok := SelectLastFailed(recs)
	if !ok || rec.Cached || rec.QuarantinedOnly {
		t.Errorf("last-failed selection wrong: %+v", rec)
	}
	// Job replay: latest command, failed context.
	recs = []RunRecord{
		{Job: "a", ExitCode: 1, Command: []string{"old"}},
		{Job: "a", ExitCode: 0, Command: []string{"new"}},
		{Job: "b", ExitCode: 1, Command: []string{"other"}},
	}
	latest, failed, ok := SelectJobReplay(recs, "a")
	if !ok || latest.Command[0] != "new" || failed.Command[0] != "old" {
		t.Errorf("job replay selection wrong: latest=%+v failed=%+v", latest, failed)
	}
	// Services from the record win.
	rec2 := &RunRecord{Services: []string{"db=postgres:15"}}
	fp := &fingerprint.Fingerprint{Services: map[string]string{"db": "postgres:16"}}
	if got := ReplayServicesForRecord(rec2, fp); len(got) != 1 || got[0] != "db=postgres:15" {
		t.Errorf("record services not preferred: %v", got)
	}
}

func TestResolveAgainstDir(t *testing.T) {
	if got := ResolveAgainstDir("/repo", "rel/cache"); got != filepath.Join("/repo", "rel/cache") {
		t.Errorf("relative resolution wrong: %s", got)
	}
	if got := ResolveAgainstDir("/repo", "/abs/cache"); got != "/abs/cache" {
		t.Errorf("absolute path changed: %s", got)
	}
	if got := ResolveAgainstDir("/repo", ""); got != "" {
		t.Errorf("empty path changed: %s", got)
	}
}
