package fingerprint

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBatchD_ParseFingerprintValidation(t *testing.T) {
	if _, err := ParseFingerprint([]byte(`{}`), "empty.json"); err == nil {
		t.Fatal("{} should be rejected")
	} else {
		for _, want := range []string{"empty.json", "os", "arch", "captured_at", "env_names"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("validation error %q missing %q", err, want)
			}
		}
	}
	noEnv := `{"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z"}`
	if _, err := ParseFingerprint([]byte(noEnv), "x.json"); err == nil ||
		!strings.Contains(err.Error(), "env_names") {
		t.Errorf("missing env_names should be named: %v", err)
	}
	emptyEnv := `{"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":[]}`
	fp, err := ParseFingerprint([]byte(emptyEnv), "x.json")
	if err != nil {
		t.Fatalf("empty env_names list is valid: %v", err)
	}
	if !fp.HasField("env_names") || fp.HasField("tools") {
		t.Errorf("presence wrong: env_names=%v tools=%v", fp.HasField("env_names"), fp.HasField("tools"))
	}
	if _, err := ParseFingerprint([]byte(`{"os":"linux","arch":"amd64","captured_at":"not-a-time","env_names":[]}`), "x.json"); err == nil {
		t.Error("unparseable captured_at should be rejected")
	}
}

func utf16Encode(s string, bigEndian bool) []byte {
	var out []byte
	if bigEndian {
		out = append(out, 0xFE, 0xFF)
	} else {
		out = append(out, 0xFF, 0xFE)
	}
	for _, r := range s {
		if bigEndian {
			out = append(out, byte(r>>8), byte(r))
		} else {
			out = append(out, byte(r), byte(r>>8))
		}
	}
	return out
}

func TestBatchD_ParseFingerprintEncodings(t *testing.T) {
	valid := `{"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":["PATH"],"format_version":1}`
	for name, data := range map[string][]byte{
		"utf8 bom": append([]byte{0xEF, 0xBB, 0xBF}, valid...),
		"utf16le":  utf16Encode(valid, false),
		"utf16be":  utf16Encode(valid, true),
		"plain":    []byte(valid),
	} {
		fp, err := ParseFingerprint(data, name+".json")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if fp.OS != "linux" || fp.FormatVersion != 1 {
			t.Errorf("%s: parsed %+v", name, fp)
		}
	}
}

func TestBatchD_PresenceGatedCompat(t *testing.T) {
	oldJSON := `{"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":["PATH"],"runtimes":{"node":"20.0.0"},"case_sensitive":true,"executable_files":1,"symlinks":0}`
	newJSON := `{"format_version":1,"os":"linux","arch":"amd64","captured_at":"2026-01-02T00:00:00Z","env_names":["PATH"],"runtimes":{"node":"18.0.0"},"tools":{"git":"2.43.0"},"case_sensitive":false,"executable_files":9,"symlinks":3}`
	oldFP, err := ParseFingerprint([]byte(oldJSON), "old.json")
	if err != nil {
		t.Fatal(err)
	}
	newFP, err := ParseFingerprint([]byte(newJSON), "new.json")
	if err != nil {
		t.Fatal(err)
	}
	diffs, notes := DiffWithNotes(oldFP, newFP)
	for _, d := range diffs {
		for _, prefix := range []string{"runtime:", "tool:", "case_sensitive", "executable_files", "symlinks"} {
			if strings.HasPrefix(d.Field, prefix) {
				t.Errorf("pre-format fingerprint produced %s diff (false critical risk): %+v", d.Field, d)
			}
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "older fingerprint format") || !strings.Contains(notes[0], "comparisons skipped") {
		t.Errorf("notes = %v, want older-format note", notes)
	}
	// Fields present in both still compare.
	if len(diffs) != 0 {
		t.Errorf("diffs = %v, want none (all differing fields are pre-format-skipped)", diffs)
	}
}

func TestBatchD_PresentEmptyToolsAndRuntimes(t *testing.T) {
	mk := func(extra string) *Fingerprint {
		fp, err := ParseFingerprint([]byte(`{"format_version":1,"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":[]`+extra+`}`), "x.json")
		if err != nil {
			t.Fatal(err)
		}
		return fp
	}
	// Present-but-empty tools: missing tool is critical.
	a := mk(`,"tools":{}`)
	b := mk(`,"tools":{"git":"2.43.0"}`)
	diffs := Diff(a, b)
	if len(diffs) != 1 || diffs[0].Field != "tool:git" || diffs[0].Severity != SeverityCritical {
		t.Errorf("present-empty tools diffs = %+v, want critical tool:git", diffs)
	}
	// Absent tools field: skipped.
	a = mk(``)
	if diffs := Diff(a, b); len(diffs) != 0 {
		t.Errorf("absent tools diffs = %+v, want none", diffs)
	}
	// Present-but-empty runtimes: missing runtime is critical.
	a = mk(`,"runtimes":{}`)
	b = mk(`,"runtimes":{"node":"20.0.0"}`)
	diffs = Diff(a, b)
	if len(diffs) != 1 || diffs[0].Field != "runtime:node" || diffs[0].Severity != SeverityCritical {
		t.Errorf("present-empty runtimes diffs = %+v", diffs)
	}
	// Unknown case sensitivity (nil) skips the comparison.
	a = mk(`,"case_sensitive":true`)
	b = mk(``)
	if diffs := Diff(a, b); len(diffs) != 0 {
		t.Errorf("unknown case_sensitive diffs = %+v, want none", diffs)
	}
}

func TestBatchD_VersionNormalization(t *testing.T) {
	a := &Fingerprint{Runtimes: map[string]string{"node": "20.11", "go": "v1.23.0"}}
	b := &Fingerprint{Runtimes: map[string]string{"node": "20.11.0", "go": "1.23"}}
	if diffs := Diff(a, b); len(diffs) != 0 {
		t.Errorf("20.11 == 20.11.0 should not diff: %+v", diffs)
	}
	b.Runtimes["node"] = "20.12.0"
	diffs := Diff(a, b)
	if len(diffs) != 1 || diffs[0].Severity != SeverityWarning {
		t.Errorf("minor drift = %+v, want one warning", diffs)
	}
}

func TestBatchD_EnvSeverityDowngrade(t *testing.T) {
	a := &Fingerprint{EnvNames: []string{"ImageOS", "PATH"}}
	b := &Fingerprint{EnvNames: []string{"PATH", "GITHUB_TOKEN", "MY_APP_KEY", "RUNNER_OS", "CI"}}
	diffs := Diff(a, b)
	byField := map[string]Difference{}
	for _, d := range diffs {
		byField[d.Field] = d
	}
	for _, f := range []string{"env:GITHUB_TOKEN", "env:RUNNER_OS", "env:CI", "env:ImageOS"} {
		if byField[f].Severity != SeverityWarning {
			t.Errorf("%s severity = %q, want warning (CI-injected)", f, byField[f].Severity)
		}
	}
	if byField["env:MY_APP_KEY"].Severity != SeverityCritical {
		t.Errorf("MY_APP_KEY severity = %q, want critical", byField["env:MY_APP_KEY"].Severity)
	}
	// Workflow-referenced CI-pattern names stay critical.
	usage := fakeUsage{env: map[string]bool{"GITHUB_TOKEN": true}, found: true}
	shown, _ := ApplyWorkflow(diffs, usage)
	for _, d := range shown {
		if d.Field == "env:GITHUB_TOKEN" && d.Severity != SeverityCritical {
			t.Errorf("workflow-referenced GITHUB_TOKEN severity = %q, want critical", d.Severity)
		}
	}
}

func TestBatchD_EnvCaseInsensitiveOnWindows(t *testing.T) {
	a := &Fingerprint{OS: "windows", EnvNames: []string{"Path", "FOO"}}
	b := &Fingerprint{OS: "windows", EnvNames: []string{"PATH", "BAR"}}
	diffs := Diff(a, b)
	var caseDiffs int
	for _, d := range diffs {
		if strings.HasPrefix(d.Field, "env:") && strings.Contains(d.Detail, "only by case") {
			caseDiffs++
			if d.Severity != SeverityWarning {
				t.Errorf("case diff severity = %q", d.Severity)
			}
		}
		if d.Field == "env:PATH" && d.Severity == SeverityCritical {
			t.Errorf("Path/PATH on windows must not be a missing-var critical: %+v", d)
		}
	}
	if caseDiffs != 1 {
		t.Errorf("case diffs = %d, want exactly 1 (%v)", caseDiffs, diffs)
	}
}

func TestBatchD_IgnorePrefixAndWarnings(t *testing.T) {
	diffs := []Difference{
		{Field: "lockfile:package-lock.json"},
		{Field: "lockfile:go.sum"},
		{Field: "env:FOO"},
		{Field: "runtime:node"},
		{Field: "git_commit"},
	}
	kept, warnings := IgnoreFieldsWithWarnings(diffs, []string{"lockfile", "env:", "git_commit", "bogus"})
	if len(kept) != 1 || kept[0].Field != "runtime:node" {
		t.Errorf("kept = %v, want only runtime:node", kept)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "bogus") {
		t.Errorf("warnings = %v, want bogus typo warning", warnings)
	}
	kept, warnings = IgnoreFieldsWithWarnings(diffs, []string{"lockfile:go.sum"})
	if len(kept) != 4 || len(warnings) != 0 {
		t.Errorf("exact ignore kept=%v warnings=%v", kept, warnings)
	}
}

func TestBatchD_OSReleaseAndArchMapping(t *testing.T) {
	cases := []struct {
		label, release string
		want           bool
	}{
		{"ubuntu-22.04", "ubuntu 24.04", false},
		{"ubuntu-22.04", "ubuntu 22.04", true},
		{"ubuntu-latest", "ubuntu 24.04", true},
		{"macos-14", "macos 15.1", false},
		{"macos-14", "macos 14.5", true},
		{"macos-latest", "macos 15.1", true},
		{"windows-latest", "ubuntu 24.04", false},
	}
	for _, c := range cases {
		if got := osReleaseMatches([]string{c.label}, c.release); got != c.want {
			t.Errorf("osReleaseMatches(%q, %q) = %v, want %v", c.label, c.release, got, c.want)
		}
	}
	archCases := map[string]string{
		"ubuntu-latest": "amd64", "ubuntu-24.04-arm": "arm64",
		"macos-13": "amd64", "macos-14": "arm64", "macos-latest": "arm64",
		"windows-latest": "amd64", "windows-11-arm": "arm64",
	}
	for label, want := range archCases {
		_, arch := runsOnPlatform(label)
		if arch != want {
			t.Errorf("runsOnPlatform(%q) arch = %q, want %q", label, arch, want)
		}
	}
	if runsOnMatches([]string{"macos-13"}, "arm64") {
		t.Error("macos-13 must not match arm64")
	}
	if !runsOnMatches([]string{"macos-13"}, "amd64") {
		t.Error("macos-13 should match amd64")
	}
}

func TestBatchD_DiffSortAndGitCommitJSON(t *testing.T) {
	a := &Fingerprint{
		OS: "linux", Arch: "amd64", Timezone: "Asia/Kolkata",
		GitCommit: "abcdef1234567890abcdef1234567890abcdef12",
		CPUCount:  8, EnvNames: []string{"ONLY_LOCAL"},
	}
	b := &Fingerprint{
		OS: "linux", Arch: "amd64", Timezone: "UTC",
		GitCommit: "1234567890abcdef1234567890abcdef12345678",
		CPUCount:  4, EnvNames: []string{},
	}
	diffs := Diff(a, b)
	if len(diffs) < 3 {
		t.Fatalf("diffs = %v", diffs)
	}
	if diffs[0].Severity != SeverityCritical {
		t.Errorf("first diff severity = %q, want critical first (%v)", diffs[0].Severity, diffs)
	}
	if diffs[len(diffs)-1].Severity != SeverityInfo {
		t.Errorf("last diff severity = %q, want info last", diffs[len(diffs)-1].Severity)
	}
	data, _ := json.Marshal(diffs)
	if !strings.Contains(string(data), "abcdef1234567890abcdef1234567890abcdef12") {
		t.Error("JSON must carry the full git_commit")
	}
	human := FormatHuman(diffs, "local", "CI")
	if strings.Contains(human, "abcdef1234567890abcdef1234567890abcdef12") {
		t.Error("human output must truncate git_commit")
	}
	if !strings.Contains(human, "abcdef123456") {
		t.Error("human output missing truncated commit")
	}
	// Empty diff marshals as [], never null, via Diff.
	if got := Diff(a, a); got == nil || len(got) != 0 {
		t.Errorf("Diff(a,a) = %v, want empty non-nil", got)
	}
}

type fakeUsage2 struct {
	fakeUsage
	tools    map[string]bool
	services map[string]bool
}

func (f fakeUsage2) UsedTool(n string) bool    { return f.tools[n] }
func (f fakeUsage2) UsedService(n string) bool { return f.services[n] }

func TestBatchD_WorkflowToolServiceEnvValueFiltering(t *testing.T) {
	diffs := []Difference{
		{Field: "tool:docker", Severity: SeverityWarning},
		{Field: "tool:make", Severity: SeverityWarning},
		{Field: "service:postgres", Severity: SeverityWarning},
		{Field: "env_value:NODE_ENV", Severity: SeverityCritical},
		{Field: "env_value:OTHER", Severity: SeverityCritical},
	}
	usage := fakeUsage2{
		fakeUsage: fakeUsage{env: map[string]bool{"NODE_ENV": true}, found: true},
		tools:     map[string]bool{"docker": true},
		services:  map[string]bool{},
	}
	shown, hidden := ApplyWorkflow(diffs, usage)
	shownFields := map[string]bool{}
	for _, d := range shown {
		shownFields[d.Field] = true
	}
	hiddenFields := map[string]bool{}
	for _, d := range hidden {
		hiddenFields[d.Field] = true
	}
	if !shownFields["tool:docker"] || !shownFields["env_value:NODE_ENV"] {
		t.Errorf("shown = %v", shown)
	}
	for _, f := range []string{"tool:make", "service:postgres", "env_value:OTHER"} {
		if !hiddenFields[f] {
			t.Errorf("%s should be hidden (shown=%v hidden=%v)", f, shown, hidden)
		}
	}
}

func TestBatchD_FixSuggestions(t *testing.T) {
	// env_value one-sided: re-capture, never set "(missing)".
	d := Difference{Field: "env_value:NODE_ENV", A: "development", B: "(missing)", Detail: "value not recorded in CI"}
	fix := Suggest(d)
	if !strings.Contains(fix, "--include-values NODE_ENV") || strings.Contains(fix, `"(missing)"`) {
		t.Errorf("env_value fix = %q", fix)
	}
	// timezone fix uses the CI value.
	d = Difference{Field: "timezone", A: "UTC", B: "Asia/Kolkata"}
	if fix := Suggest(d); !strings.Contains(fix, "Asia/Kolkata") {
		t.Errorf("timezone fix = %q, want CI value", fix)
	}
	// Runtime actions.
	d = Difference{Field: "runtime:rust", A: "1.83.0", B: "(missing)", Detail: "missing in CI"}
	if fix := Suggest(d); !strings.Contains(fix, "dtolnay/rust-toolchain") {
		t.Errorf("rust fix = %q", fix)
	}
	d = Difference{Field: "runtime:java", A: "21", B: "17", Severity: SeverityCritical}
	if fix := Suggest(d); !strings.Contains(fix, "setup-java") || !strings.Contains(fix, "temurin") {
		t.Errorf("java fix = %q", fix)
	}
	// Per-lockfile install commands.
	lockCases := map[string]string{
		"lockfile:package-lock.json":     "npm ci",
		"lockfile:yarn.lock":             "yarn install --frozen-lockfile",
		"lockfile:pnpm-lock.yaml":        "pnpm install --frozen-lockfile",
		"lockfile:go.sum":                "go mod tidy",
		"lockfile:Cargo.lock":            "cargo fetch",
		"lockfile:Gemfile.lock":          "bundle install",
		"lockfile:composer.lock":         "composer install",
		"lockfile:poetry.lock":           "poetry install",
		"lockfile:sub/package-lock.json": "npm ci",
	}
	for field, want := range lockCases {
		if fix := Suggest(Difference{Field: field}); !strings.Contains(fix, want) {
			t.Errorf("%s fix = %q, want %q", field, fix, want)
		}
	}
}

func TestBatchD_SARIFCollisionRedactionLocations(t *testing.T) {
	diffs := []Difference{
		{Field: "env:FOO-BAR", A: "set", B: "(missing)", Severity: SeverityCritical},
		{Field: "env:FOO/BAR", A: "set", B: "(missing)", Severity: SeverityCritical},
		{Field: "env_value:API_SECRET", A: "hunter2value", B: "correcthorse", Detail: "value differs", Severity: SeverityCritical, Fix: Suggest(Difference{Field: "env_value:API_SECRET", A: "hunter2value", B: "correcthorse"})},
		{Field: "lockfile:package-lock.json", A: "aaa", B: "bbb", Severity: SeverityCritical},
	}
	data, err := ToSARIF(diffs)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if strings.Contains(s, "hunter2value") || strings.Contains(s, "correcthorse") {
		t.Errorf("SARIF leaks env_value values:\n%s", s)
	}
	if !strings.Contains(s, "value differs") || !strings.Contains(s, "sha256:") {
		t.Errorf("SARIF env_value should say differs + hash:\n%s", s)
	}
	if !strings.Contains(s, `"uri": "package-lock.json"`) {
		t.Errorf("lockfile SARIF location should be the lockfile path:\n%s", s)
	}
	if !strings.Contains(s, `"uri": "localci-diff"`) || !strings.Contains(s, "localciField") {
		t.Errorf("SARIF should keep localci-diff + partialFingerprints:\n%s", s)
	}
	var report struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, r := range report.Runs[0].Tool.Driver.Rules {
		if ids[r.ID] {
			t.Errorf("duplicate SARIF rule id %q (collision not disambiguated)", r.ID)
		}
		ids[r.ID] = true
	}
	if len(ids) != 4 {
		t.Errorf("rule ids = %v, want 4 distinct", ids)
	}
}

func TestBatchD_CaptureDirStat(t *testing.T) {
	if _, err := Capture(filepath.Join(t.TempDir(), "does-not-exist")); err == nil {
		t.Error("capture of missing dir should error")
	}
	f := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Capture(f); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("capture of a file should error 'not a directory': %v", err)
	}
	fp, err := Capture(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if fp.FormatVersion != CurrentFormatVersion {
		t.Errorf("captured format_version = %d, want %d", fp.FormatVersion, CurrentFormatVersion)
	}
	if fp.CaseSensitive == nil {
		t.Error("case probe on a temp dir should be known")
	}
}

func TestBatchD_GoProbeAndVersionParsing(t *testing.T) {
	if got := parseGitVersion("git version 2.43.0"); got != "2.43.0" {
		t.Errorf("parseGitVersion = %q", got)
	}
	if got := parseGCCVersion("gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0"); got != "13.2.0" {
		t.Errorf("parseGCCVersion = %q", got)
	}
	if got := parseGCCVersion("gcc (GCC) 12.3.0"); got != "12.3.0" {
		t.Errorf("parseGCCVersion = %q", got)
	}
	if got := parseRubyVersion("ruby 3.2.2p53 (2023-03-30)"); got != "3.2.2" {
		t.Errorf("parseRubyVersion = %q", got)
	}
	if got := parseGoVersion("go version go1.23.0 linux/amd64"); got != "1.23.0" {
		t.Errorf("parseGoVersion = %q", got)
	}

	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\necho 'go version go1.99.0 linux/amd64'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if got := runtimes()["go"]; got != "1.99.0" {
		t.Errorf("go probe = %q, want PATH go 1.99.0", got)
	}
	// No go on PATH: omitted, never the toolchain version.
	t.Setenv("PATH", t.TempDir())
	if _, ok := runtimes()["go"]; ok {
		t.Error("go must be omitted when absent from PATH")
	}
}

func TestBatchD_CommandVersionNonZeroAndBanner(t *testing.T) {
	bin := t.TempDir()
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("failver", "#!/bin/sh\necho 'failver 1.2.3'\nexit 1\n")
	write("bannerver", "#!/bin/sh\necho 'some banner'\necho 'bannerver 4.5.6'\n")
	write("failnoversion", "#!/bin/sh\necho 'no version here'\nexit 1\n")
	t.Setenv("PATH", bin)
	if got := commandVersion("failver", "--version"); got != "failver 1.2.3" {
		t.Errorf("non-zero exit with version output = %q, want recorded", got)
	}
	if got := commandVersion("bannerver", "--version"); got != "bannerver 4.5.6" {
		t.Errorf("banner line handling = %q, want version line", got)
	}
	if got := commandVersion("failnoversion", "--version"); got != "" {
		t.Errorf("non-zero without version = %q, want empty", got)
	}
}

func TestBatchD_CaseSensitiveUnknown(t *testing.T) {
	if got := caseSensitive(filepath.Join(t.TempDir(), "nope")); got != nil {
		t.Errorf("caseSensitive(missing dir) = %v, want nil (unknown)", got)
	}
	if got := caseSensitive(t.TempDir()); got == nil {
		t.Error("caseSensitive(temp dir) should be known")
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestBatchD_GitFactsUnicodeAndBinarySample(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	// 101 binary files (NUL content, no skipped extension)
	// sorting before the CRLF text file: binary files must
	// not consume the 100-file sample.
	for i := 0; i < 101; i++ {
		name := filepath.Join(dir, fmt.Sprintf("a%03d.dat", i))
		if err := os.WriteFile(name, []byte{'x', 0, 'y'}, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	unicodeName := "café-ünïcode.txt"
	if err := os.WriteFile(filepath.Join(dir, unicodeName), []byte("line\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "-A")
	le, _, _ := gitFacts(dir)
	if le != "crlf" {
		t.Errorf("lineEndings = %q, want crlf (unicode name + binary files must not eat the sample)", le)
	}
}

func TestBatchD_GitFactsFIFOSkipped(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	runGit(t, dir, "init", "-q")
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "add", "a.txt")
	// Replace the tracked file with a FIFO: gitFacts must
	// skip it (Lstat regular-only), never block opening it.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("mkfifo", p).Run(); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		le, _, _ := gitFacts(dir)
		done <- le
	}()
	select {
	case le := <-done:
		if le != "" {
			t.Errorf("FIFO sample lineEndings = %q, want empty", le)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gitFacts blocked on a FIFO")
	}
}

func TestBatchD_DockerfileParsing(t *testing.T) {
	dir := t.TempDir()
	df := "ARG IMG=redis:7\nFROM golang:1.23 AS build\nFROM\t${IMG}\n"
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(df), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DockerfileBase(dir); got != "redis:7" {
		t.Errorf("DockerfileBase = %q, want redis:7 (last FROM, tab split, ARG default)", got)
	}
	// Unresolved ARG: skipped with a note.
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM ${MISSING}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	img, note := DockerfileBaseWithNote(dir)
	if img != "" || !strings.Contains(note, "MISSING") {
		t.Errorf("unresolved ARG img=%q note=%q", img, note)
	}
	// ${ARG:-default} form.
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM ${IMG:-node:20}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DockerfileBase(dir); got != "node:20" {
		t.Errorf("ARG:-default = %q", got)
	}
	// Lowercase dockerfile.
	dir2 := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir2, "dockerfile"), []byte("FROM alpine:3.19\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := DockerfileBase(dir2); got != "alpine:3.19" {
		t.Errorf("lowercase dockerfile = %q", got)
	}
}

func TestBatchD_LockfileCRLFHashAndShallowest(t *testing.T) {
	dir := t.TempDir()
	lf := []byte("{\n  \"name\": \"x\"\n}\n")
	p := filepath.Join(dir, "package-lock.json")
	if err := os.WriteFile(p, lf, 0o644); err != nil {
		t.Fatal(err)
	}
	h1, err := sha256File(p)
	if err != nil {
		t.Fatal(err)
	}
	crlf := []byte("{\r\n  \"name\": \"x\"\r\n}\r\n")
	if err := os.WriteFile(p, crlf, 0o644); err != nil {
		t.Fatal(err)
	}
	h2, err := sha256File(p)
	if err != nil {
		t.Fatal(err)
	}
	if h1 != h2 {
		t.Errorf("CRLF lockfile hash %s != LF hash %s", h2, h1)
	}

	data := []byte(`{"packages":{
		"node_modules/a/node_modules/b":{"version":"1.0.0"},
		"node_modules/b":{"version":"2.0.0"}}}`)
	for i := 0; i < 20; i++ {
		pkgs := parseLockfile("package-lock.json", data)
		if pkgs["b"] != "2.0.0" {
			t.Fatalf("shallowest node_modules should win deterministically, got %v", pkgs)
		}
	}
}

func TestBatchD_HashMapNormalization(t *testing.T) {
	a := baseFP()
	a.Tools, a.Services, a.Lockfiles = nil, nil, nil
	a.FormatVersion = 0
	b := baseFP()
	b.Tools, b.Services, b.Lockfiles = map[string]string{}, map[string]string{}, map[string]string{}
	b.FormatVersion = 1
	ha, err := Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := Hash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Errorf("nil vs empty maps / format_version changed hash:\n%s\n%s", ha, hb)
	}
}

func TestBatchD_BaselineOSDisqualifyAndCorruptWarning(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// macOS baseline scores higher on runtimes; the Linux
	// baseline must still win for a Linux CI (OS disqualifies).
	write("macos.json", `{"format_version":1,"os":"darwin","arch":"arm64","captured_at":"2026-01-01T00:00:00Z","env_names":[],"runtimes":{"node":"20.0.0","go":"1.23.0","python":"3.12.0"}}`)
	write("ubuntu.json", `{"format_version":1,"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":[],"runtimes":{"node":"22.0.0"}}`)
	write("corrupt.json", `{oops`)
	write("invalid.json", `{}`)
	ci := &Fingerprint{OS: "linux", Arch: "amd64", Runtimes: map[string]string{"node": "20.9.0", "go": "1.23.0", "python": "3.12.0"}}
	path, _, warnings, err := PickBaselineWithWarnings(dir, ci)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "ubuntu.json" {
		t.Errorf("picked %s, want ubuntu.json (OS mismatch disqualifies)", path)
	}
	joined := strings.Join(warnings, " ")
	if !strings.Contains(joined, "corrupt.json") || !strings.Contains(joined, "invalid.json") {
		t.Errorf("warnings should name skipped corrupt candidates: %v", warnings)
	}
	// No same-OS candidate: best score wins with a warning.
	ciWin := &Fingerprint{OS: "windows", Arch: "amd64", Runtimes: map[string]string{"node": "20.9.0"}}
	path, _, warnings, err = PickBaselineWithWarnings(dir, ciWin)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "macos.json" {
		t.Errorf("no same-OS: picked %s, want macos.json (best runtime score)", path)
	}
	if !strings.Contains(strings.Join(warnings, " "), "no baseline") {
		t.Errorf("no same-OS fallback should warn: %v", warnings)
	}
	// Nil guards.
	if _, _, err := PickBaseline(dir, nil); err == nil {
		t.Error("PickBaseline(nil ci) should error")
	}
	if diffs := Diff(nil, ci); len(diffs) != 0 {
		t.Errorf("Diff(nil, x) = %v", diffs)
	}
}

func TestBatchD_StalenessNamesFile(t *testing.T) {
	old := &Fingerprint{CapturedAt: time.Now().AddDate(0, 0, -40).UTC()}
	w := StalenessWarningForFile(old, BaselineMaxAgeDays, "/x/.localci/base.json")
	if !strings.Contains(w, "/x/.localci/base.json") || !strings.Contains(w, "40 days old") {
		t.Errorf("staleness warning = %q", w)
	}
}
