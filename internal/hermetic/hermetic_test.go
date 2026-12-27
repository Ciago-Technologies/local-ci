package hermetic

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

func testFP() *fingerprint.Fingerprint {
	return &fingerprint.Fingerprint{
		OS: "linux", Arch: "amd64", Timezone: "UTC",
		Runtimes: map[string]string{"go": "1.23.4"},
		EnvNames: []string{"PATH", "CI"},
	}
}

func TestCacheKeyStabilityAndSensitivity(t *testing.T) {
	fp := testFP()
	h, err := fingerprint.Hash(fp)
	if err != nil {
		t.Fatal(err)
	}
	inputs := map[string]string{"go.sum": "aaa", ".github/workflows/ci.yml": "bbb"}
	k1, err := CacheKey(h, "test", []string{"go", "test", "./..."}, false, "golang:1.23", inputs)
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := CacheKey(h, "test", []string{"go", "test", "./..."}, false, "golang:1.23", inputs)
	if k1 != k2 {
		t.Error("same inputs produced different keys")
	}
	// Input change busts the key.
	inputs2 := map[string]string{"go.sum": "ccc", ".github/workflows/ci.yml": "bbb"}
	k3, _ := CacheKey(h, "test", []string{"go", "test", "./..."}, false, "golang:1.23", inputs2)
	if k1 == k3 {
		t.Error("input hash change did not bust the key")
	}
	// Command change busts the key.
	k4, _ := CacheKey(h, "test", []string{"go", "test", "-race", "./..."}, false, "golang:1.23", inputs)
	if k1 == k4 {
		t.Error("command change did not bust the key")
	}
	// Env VALUES never key: fingerprints differing only in opt-in
	// values hash identically, so keys match.
	fp2 := testFP()
	fp2.EnvValues = map[string]string{"NODE_ENV": "production"}
	h2, _ := fingerprint.Hash(fp2)
	if h != h2 {
		t.Fatal("fingerprint hash keyed on env values")
	}
	k5, _ := CacheKey(h2, "test", []string{"go", "test", "./..."}, false, "golang:1.23", inputs)
	if k1 != k5 {
		t.Error("env value difference changed the cache key")
	}
	// Runtime drift busts the key (via fingerprint hash).
	fp3 := testFP()
	fp3.Runtimes["go"] = "1.24.0"
	h3, _ := fingerprint.Hash(fp3)
	k6, _ := CacheKey(h3, "test", []string{"go", "test", "./..."}, false, "golang:1.23", inputs)
	if k1 == k6 {
		t.Error("runtime drift did not bust the key")
	}
}

func TestCollectInputs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), []byte("sumdata"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "src", "main.go"), []byte("package main"), 0o644); err != nil {
		t.Fatal(err)
	}
	fp := testFP()
	fp.Lockfiles = map[string]string{"go.sum": "recordedhash"}
	inputs, err := CollectInputs(dir, fp, "", []string{"src/*.go"})
	if err != nil {
		t.Fatal(err)
	}
	if inputs["go.sum"] != "recordedhash" {
		t.Errorf("lockfile input missing: %v", inputs)
	}
	want, _ := HashFile(filepath.Join(dir, "src", "main.go"))
	if inputs["src/main.go"] != want {
		t.Errorf("glob input wrong: %v", inputs)
	}
}

func TestCachePutGetListPrune(t *testing.T) {
	cacheDir := t.TempDir()
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	entry := CacheEntry{
		Key: "abc123", Job: "test", ExitCode: 0, DurationMS: 1500,
		CreatedAt: now, FingerprintHash: "fp1",
		Tests: []TestResult{{Name: "TestX", Status: StatusPass}},
	}
	if err := CachePut(cacheDir, entry, "line1\nline2\n", ""); err != nil {
		t.Fatal(err)
	}
	got, log, found, err := CacheGet(cacheDir, "abc123")
	if err != nil || !found {
		t.Fatalf("get: found=%v err=%v", found, err)
	}
	if got.ExitCode != 0 || got.Tests[0].Name != "TestX" || !strings.Contains(log, "line2") {
		t.Errorf("roundtrip wrong: %+v log=%q", got, log)
	}
	if _, _, found, _ := CacheGet(cacheDir, "missing"); found {
		t.Error("missing key reported found")
	}
	infos, err := CacheList(cacheDir)
	if err != nil || len(infos) != 1 {
		t.Fatalf("list: %v %v", infos, err)
	}
	// Prune: entry is 40 days old at prune time.
	removed, err := CachePrune(cacheDir, 30*24*time.Hour, now.Add(40*24*time.Hour))
	if err != nil || removed != 1 {
		t.Fatalf("prune: removed=%d err=%v", removed, err)
	}
	infos, _ = CacheList(cacheDir)
	if len(infos) != 0 {
		t.Error("entry survived prune")
	}
}

func TestCacheArtifactsRoundtrip(t *testing.T) {
	cacheDir := t.TempDir()
	art := t.TempDir()
	if err := os.WriteFile(filepath.Join(art, "out.txt"), []byte("built"), 0o644); err != nil {
		t.Fatal(err)
	}
	entry := CacheEntry{Key: "k1", Job: "build", CreatedAt: time.Now()}
	if err := CachePut(cacheDir, entry, "log", art); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	restored, err := CacheRestoreArtifacts(cacheDir, "k1", dest)
	if err != nil || !restored {
		t.Fatalf("restore: %v %v", restored, err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "out.txt"))
	if err != nil || string(data) != "built" {
		t.Errorf("artifact content wrong: %q %v", data, err)
	}
}

func TestParseAge(t *testing.T) {
	cases := map[string]time.Duration{
		"30d": 30 * 24 * time.Hour,
		"2w":  14 * 24 * time.Hour,
		"12h": 12 * time.Hour,
		"45m": 45 * time.Minute,
	}
	for s, want := range cases {
		got, err := ParseAge(s)
		if err != nil || got != want {
			t.Errorf("ParseAge(%q) = %v, %v; want %v", s, got, err, want)
		}
	}
	if _, err := ParseAge("banana"); err == nil {
		t.Error("ParseAge(banana) should fail")
	}
}

func TestHistoryRoundtrip(t *testing.T) {
	dir := t.TempDir()
	recs, err := LoadHistory(dir)
	if err != nil || len(recs) != 0 {
		t.Fatalf("missing history: %v %v", recs, err)
	}
	rec := RunRecord{
		Timestamp: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
		Job:       "test", ExitCode: 1, FingerprintHash: "fp1", GitCommit: "c1",
		Tests: []TestResult{{Name: "TestX", Package: "pkg", Status: StatusFail}},
	}
	if err := AppendHistory(dir, rec); err != nil {
		t.Fatal(err)
	}
	rec.ExitCode = 0
	rec.Tests[0].Status = StatusPass
	if err := AppendHistory(dir, rec); err != nil {
		t.Fatal(err)
	}
	// A corrupted line must not brick loading.
	f, _ := os.OpenFile(HistoryPath(dir), os.O_APPEND|os.O_WRONLY, 0o644)
	_, _ = f.WriteString("{not json\n")
	_ = f.Close()
	recs, err = LoadHistory(dir)
	if err != nil || len(recs) != 2 {
		t.Fatalf("load: %d records, err %v", len(recs), err)
	}
	if recs[0].Tests[0].Status != StatusFail || recs[1].ExitCode != 0 {
		t.Errorf("records wrong: %+v", recs)
	}
}

func TestParseGoTestJSON(t *testing.T) {
	out := `{"Action":"run","Package":"pkg","Test":"TestA"}
{"Action":"pass","Package":"pkg","Test":"TestA","Elapsed":0.5}
{"Action":"run","Package":"pkg","Test":"TestB"}
{"Action":"fail","Package":"pkg","Test":"TestB","Elapsed":1.2}
{"Action":"skip","Package":"pkg","Test":"TestC"}
{"Action":"fail","Package":"pkg","Elapsed":2.0}
not json noise
{"Action":"pass","Package":"pkg","Test":"TestB","Elapsed":0.3}
`
	tests := ParseGoTestJSON(strings.NewReader(out))
	if len(tests) != 3 {
		t.Fatalf("want 3 tests, got %v", tests)
	}
	byName := map[string]TestResult{}
	for _, tr := range tests {
		byName[tr.Name] = tr
	}
	if byName["TestA"].Status != StatusPass || byName["TestA"].DurationMS != 500 {
		t.Errorf("TestA wrong: %+v", byName["TestA"])
	}
	// Any-fail wins across iterations (Batch C): TestB failed
	// then passed, so it is a failure marked Flaky.
	if byName["TestB"].Status != StatusFail || !byName["TestB"].Flaky {
		t.Errorf("TestB should be fail+Flaky (any-fail wins): %+v", byName["TestB"])
	}
	if byName["TestC"].Status != StatusSkip {
		t.Errorf("TestC wrong: %+v", byName["TestC"])
	}
}

func TestParseJUnit(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<testsuites><testsuite name="s" tests="4">
<testcase classname="pkg.Mod" name="test_ok" time="0.5"/>
<testcase classname="pkg.Mod" name="test_bad" time="1.0"><failure message="boom"/></testcase>
<testcase classname="pkg.Mod" name="test_err"><error message="kaboom"/></testcase>
<testcase classname="pkg.Mod" name="test_skip"><skipped/></testcase>
</testsuite></testsuites>`
	tests, err := ParseJUnit([]byte(xmlData))
	if err != nil {
		t.Fatal(err)
	}
	if len(tests) != 4 {
		t.Fatalf("want 4, got %v", tests)
	}
	want := map[string]string{
		"test_ok": StatusPass, "test_bad": StatusFail,
		"test_err": StatusFail, "test_skip": StatusSkip,
	}
	for _, tr := range tests {
		if want[tr.Name] != tr.Status {
			t.Errorf("%s: got %s want %s", tr.Name, tr.Status, want[tr.Name])
		}
		if tr.Package != "pkg.Mod" {
			t.Errorf("%s package: %q", tr.Name, tr.Package)
		}
	}
}

func flakyHistory() []RunRecord {
	base := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	mk := func(i int, exit int, testStatus string, commit string) RunRecord {
		return RunRecord{
			Timestamp: base.Add(time.Duration(i) * time.Hour),
			Job:       "test", ExitCode: exit,
			FingerprintHash: "fp1", GitCommit: commit,
			Tests: []TestResult{
				{Name: "TestFlaky", Package: "pkg", Status: testStatus},
				{Name: "TestStable", Package: "pkg", Status: StatusPass},
			},
		}
	}
	return []RunRecord{
		mk(0, 0, StatusPass, "c1"),
		mk(1, 1, StatusFail, "c1"),
		mk(2, 0, StatusPass, "c1"),
		mk(3, 1, StatusFail, "c1"),
		mk(4, 0, StatusPass, "c1"),
		// Different commit: failure here is not flakiness evidence
		// for c1, and a single fail at c2 is not flaky either.
		mk(5, 1, StatusFail, "c2"),
	}
}

func TestDetectFlaky(t *testing.T) {
	detected := DetectFlaky(flakyHistory(), 20)
	var testEntry *FlakyEntry
	for i := range detected {
		if detected[i].Kind == "test" && detected[i].Name == "TestFlaky" {
			testEntry = &detected[i]
		}
		if detected[i].Name == "TestStable" {
			t.Error("stable test flagged flaky")
		}
	}
	if testEntry == nil {
		t.Fatalf("TestFlaky not detected: %v", detected)
	}
	if testEntry.Flips != 4 || testEntry.Passes != 3 || testEntry.Fails != 2 {
		t.Errorf("flips/passes/fails wrong: %+v", *testEntry)
	}
	if testEntry.GitCommit != "c1" {
		t.Errorf("flaky group should be commit c1: %+v", *testEntry)
	}
	// Job-level flakiness also detected.
	foundJob := false
	for _, d := range detected {
		if d.Kind == "job" {
			foundJob = true
		}
	}
	if !foundJob {
		t.Error("job-level flakiness not detected")
	}
	// Cached records are not evidence.
	recs := flakyHistory()
	for i := range recs {
		recs[i].Cached = true
	}
	if d := DetectFlaky(recs, 20); len(d) != 0 {
		t.Errorf("cached records produced flaky entries: %v", d)
	}
	// Window: last 2 fresh runs (pass@c1, fail@c2) — no same-group flips.
	if d := DetectFlaky(flakyHistory(), 2); len(d) != 0 {
		t.Errorf("window=2 should find nothing: %v", d)
	}
}

func TestQuarantineMergeAndEvaluate(t *testing.T) {
	detected := DetectFlaky(flakyHistory(), 20)
	merged := MergeQuarantine(nil, detected, 2)
	found := false
	for _, e := range merged {
		if e.Name == "TestFlaky" {
			found = true
			if e.Flips < 2 {
				t.Errorf("flips too low: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("TestFlaky not quarantined: %v", merged)
	}
	// Below threshold: nothing new.
	if m := MergeQuarantine(nil, detected, 99); len(m) != 0 {
		t.Errorf("min-flips=99 quarantined anyway: %v", m)
	}
	// Evaluate: only quarantined failures => onlyQuarantined.
	tests := []TestResult{
		{Name: "TestFlaky", Package: "pkg", Status: StatusFail},
		{Name: "TestStable", Package: "pkg", Status: StatusPass},
	}
	only, q, other := EvaluateQuarantine(tests, merged)
	if !only || len(q) != 1 || len(other) != 0 {
		t.Errorf("evaluate wrong: only=%v q=%v other=%v", only, q, other)
	}
	// A non-quarantined failure breaks it.
	tests = append(tests, TestResult{Name: "TestReal", Package: "pkg", Status: StatusFail})
	only, _, other = EvaluateQuarantine(tests, merged)
	if only || len(other) != 1 {
		t.Errorf("real failure should break quarantine-only: only=%v other=%v", only, other)
	}
	// No failures at all: not quarantine-only (nothing to excuse).
	only, _, _ = EvaluateQuarantine([]TestResult{{Name: "TestStable", Status: StatusPass}}, merged)
	if only {
		t.Error("no failures must not count as quarantine-only")
	}
}

func TestQuarantineFileRoundtrip(t *testing.T) {
	dir := t.TempDir()
	entries := []QuarantineEntry{
		{Name: "TestFlaky", Package: "pkg", Kind: "test", Flips: 4,
			FirstSeen: "2026-12-02T10:00:00Z", LastSeen: "2026-12-02T14:00:00Z"},
	}
	if err := SaveQuarantine(dir, entries); err != nil {
		t.Fatal(err)
	}
	got, err := LoadQuarantine(dir)
	if err != nil || len(got) != 1 || got[0].Name != "TestFlaky" || got[0].Flips != 4 {
		t.Fatalf("roundtrip: %v %v", got, err)
	}
}

func TestStablePassingCandidates(t *testing.T) {
	base := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	var recs []RunRecord
	statuses := []string{StatusFail, StatusPass, StatusPass, StatusPass, StatusPass}
	for i, s := range statuses {
		recs = append(recs, RunRecord{
			Timestamp: base.Add(time.Duration(i) * time.Hour),
			Job:       "test", FingerprintHash: "fp1", GitCommit: "c1",
			Tests: []TestResult{{Name: "TestFixed", Package: "pkg", Status: s}},
		})
	}
	entries := []QuarantineEntry{{Name: "TestFixed", Package: "pkg", Kind: "test", Flips: 2}}
	cands := StablePassingCandidates(recs, entries, 3)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %v", cands)
	}
	// Recent failure => not a candidate.
	recs[len(recs)-1].Tests[0].Status = StatusFail
	if c := StablePassingCandidates(recs, entries, 3); len(c) != 0 {
		t.Errorf("recently-failing test flagged candidate: %v", c)
	}
}

func TestSelectLastFailedAndForJob(t *testing.T) {
	recs := []RunRecord{
		{Job: "a", ExitCode: 1},
		{Job: "b", ExitCode: 0},
		{Job: "a", ExitCode: 0},
		{Job: "b", ExitCode: 2},
	}
	rec, ok := SelectLastFailed(recs)
	if !ok || rec.Job != "b" || rec.ExitCode != 2 {
		t.Errorf("last failed wrong: %+v", rec)
	}
	rec, ok = SelectForJob(recs, "a")
	if !ok || rec.ExitCode != 1 {
		t.Errorf("job a should select its failed run: %+v", rec)
	}
	if _, ok := SelectForJob(recs, "nope"); ok {
		t.Error("unknown job selected")
	}
	if _, ok := SelectLastFailed([]RunRecord{{Job: "x", ExitCode: 0}}); ok {
		t.Error("all-pass history selected a failure")
	}
}

func TestReplayImage(t *testing.T) {
	cases := []struct {
		runtimes map[string]string
		command  []string
		want     string
		warn     bool
	}{
		// Patch truncation (1.23.4 -> 1.23) warns since Batch C.
		{map[string]string{"go": "1.23.4"}, []string{"go", "test", "./..."}, "golang:1.23", true},
		{map[string]string{"node": "v20.11.0"}, []string{"npm", "test"}, "node:20.11", true},
		{map[string]string{"python": "3.12.1"}, []string{"pytest", "-q"}, "python:3.12", true},
		{map[string]string{"java": "21.0.1"}, []string{"mvn", "test"}, "eclipse-temurin:21", true},
		{map[string]string{"rust": "1.75.0"}, []string{"cargo", "test"}, "rust:1.75", true},
		{map[string]string{"go": "1.23"}, []string{"go", "test"}, "golang:1.23", false},
		{map[string]string{"go": "1.23.4"}, []string{"make", "check"}, "golang:1.23", true},
		{map[string]string{"node": "v20.11.0"}, []string{"go", "test"}, "golang:latest", true},
		{map[string]string{"go": "weird"}, []string{"go", "test"}, "golang:latest", true},
	}
	for _, c := range cases {
		fp := &fingerprint.Fingerprint{Runtimes: c.runtimes}
		img, warnings := ReplayImage(fp, c.command, false)
		if img != c.want {
			t.Errorf("runtimes %v cmd %v: got %s want %s", c.runtimes, c.command, img, c.want)
		}
		if c.warn && len(warnings) == 0 {
			t.Errorf("runtimes %v cmd %v: expected a warning", c.runtimes, c.command)
		}
		if !c.warn && len(warnings) != 0 {
			t.Errorf("runtimes %v cmd %v: unexpected warnings %v", c.runtimes, c.command, warnings)
		}
	}
	// No runtimes: falls back with a warning, never silently.
	fp := &fingerprint.Fingerprint{RunnerImage: "ubuntu24/20251123.1"}
	img, warnings := ReplayImage(fp, []string{"make"}, false)
	if img != "ubuntu:24.04" || len(warnings) == 0 {
		t.Errorf("fallback wrong: %s %v", img, warnings)
	}
}

func TestReplayDryRunCommand(t *testing.T) {
	fp := &fingerprint.Fingerprint{
		Timezone: "Asia/Kolkata", Locale: "en_US.UTF-8",
		Runtimes: map[string]string{"go": "1.23.4"},
		Services: map[string]string{"db": "postgres:16"},
	}
	img, _ := ReplayImage(fp, []string{"go", "test", "./..."}, false)
	opts := container.Options{
		Image: img, Dir: ".",
		Env:      ReplayEnv(fp),
		Services: ReplayServices(fp),
		Command:  []string{"go", "test", "./..."},
		DryRun:   true,
	}
	// Dry-run and real argv carry bare env names only; values
	// travel via the docker client environment, never argv.
	s, err := container.DryRunString(opts, img)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"golang:1.23", "-e TZ", "-e LANG", "go test ./..."} {
		if !strings.Contains(s, want) {
			t.Errorf("dry-run command missing %q: %s", want, s)
		}
	}
	argv, err := container.BuildArgs(opts, img)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"-e TZ", "-e LANG"} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker argv missing %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "Asia/Kolkata") || strings.Contains(joined, "en_US.UTF-8") {
		t.Errorf("env values must not ride in argv: %s", joined)
	}
	svcs := opts.ServiceStartCommands()
	if len(svcs) != 1 || svcs[0][len(svcs[0])-1] != "postgres:16" {
		t.Errorf("service commands wrong: %v", svcs)
	}
}
