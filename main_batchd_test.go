package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// captureOutErr runs fn with os.Stdout/os.Stderr redirected to
// pipes and returns what was written.
func captureOutErr(t *testing.T, fn func() int) (int, string, string) {
	t.Helper()
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW
	code := fn()
	_ = outW.Close()
	_ = errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	out, _ := io.ReadAll(outR)
	errOut, _ := io.ReadAll(errR)
	_ = outR.Close()
	_ = errR.Close()
	return code, string(out), string(errOut)
}

func writeFP(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const fpA = `{"format_version":1,"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":["PATH"],"timezone":"Asia/Kolkata","runtimes":{"node":"20.11.0"},"cpu_count":8,"git_commit":"abcdef1234567890abcdef1234567890abcdef12","lockfiles":{"package-lock.json":"aaa"}}`
const fpB = `{"format_version":1,"os":"linux","arch":"amd64","captured_at":"2026-01-01T00:00:00Z","env_names":["PATH","ONLY_CI"],"timezone":"UTC","runtimes":{"node":"20.9.0"},"cpu_count":4,"git_commit":"1234567890abcdef1234567890abcdef12345678","lockfiles":{"package-lock.json":"bbb"}}`

func TestBatchD_CaptureDirAndOutput(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := captureOutErr(t, func() int {
		return runCapture([]string{"--dir", filepath.Join(dir, "missing")})
	})
	if code != 2 {
		t.Errorf("capture missing dir code=%d, want 2 (stderr %q)", code, errOut)
	}
	file := writeFP(t, dir, "file.txt", "x")
	code, _, _ = captureOutErr(t, func() int {
		return runCapture([]string{"--dir", file})
	})
	if code != 2 {
		t.Errorf("capture file dir code=%d, want 2", code)
	}
	// -o creates parent dirs.
	out := filepath.Join(dir, "sub", "nested", "fp.json")
	code, _, errOut = captureOutErr(t, func() int {
		return runCapture([]string{"--dir", dir, "-o", out})
	})
	if code != 0 {
		t.Fatalf("capture -o code=%d stderr=%q", code, errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"format_version": 1`) {
		t.Errorf("captured fingerprint missing format_version:\n%s", data)
	}
}

func TestBatchD_CaptureStdoutWriteError(t *testing.T) {
	dir := t.TempDir()
	_, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close() // writes to a closed pipe fail
	oldOut, oldErr := os.Stdout, os.Stderr
	devnull, _ := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	os.Stdout, os.Stderr = w, devnull
	code := runCapture([]string{"--dir", dir})
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = devnull.Close()
	if code != 2 {
		t.Errorf("capture with failing stdout code=%d, want 2", code)
	}
}

func TestBatchD_CaptureSecretWarningAndPerms(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MY_SECRET_TOKEN", "shhh-value")
	out := filepath.Join(dir, "fp.json")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := captureOutErr(t, func() int {
		return runCapture([]string{"--dir", dir, "-o", out, "--include-values", "MY_SECRET_TOKEN"})
	})
	if code != 0 {
		t.Fatalf("capture code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(errOut, "WARNING") || !strings.Contains(errOut, "MY_SECRET_TOKEN") {
		t.Errorf("secret-like include-values should warn loudly: %q", errOut)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("fingerprint with env_values mode = %o, want 600", info.Mode().Perm())
	}
}

func TestBatchD_DiffJSONEmptyAndGitCommit(t *testing.T) {
	dir := t.TempDir()
	a := writeFP(t, dir, "a.json", fpA)
	same := writeFP(t, dir, "same.json", fpA)
	code, out, _ := captureOutErr(t, func() int {
		return runDiff([]string{"--json", a, same})
	})
	if code != 0 || strings.TrimSpace(out) != "[]" {
		t.Errorf("identical diff --json code=%d out=%q, want 0 and []", code, out)
	}
	b := writeFP(t, dir, "b.json", fpB)
	code, out, _ = captureOutErr(t, func() int {
		return runDiff([]string{"--json", a, b})
	})
	if code != 1 {
		t.Fatalf("diff code=%d, want 1", code)
	}
	if !strings.Contains(out, "abcdef1234567890abcdef1234567890abcdef12") {
		t.Errorf("JSON diff should carry full git_commit:\n%s", out)
	}
	code, out, _ = captureOutErr(t, func() int {
		return runDiff([]string{a, b})
	})
	if code != 1 || strings.Contains(out, "abcdef1234567890abcdef1234567890abcdef12") {
		t.Errorf("human diff should truncate git_commit:\n%s", out)
	}
	if !strings.Contains(out, "abcdef123456") {
		t.Errorf("human diff missing truncated commit:\n%s", out)
	}
}

func TestBatchD_DiffFlagConflictsAndHints(t *testing.T) {
	dir := t.TempDir()
	a := writeFP(t, dir, "a.json", fpA)
	b := writeFP(t, dir, "b.json", fpB)
	for name, args := range map[string][]string{
		"sarif-out without sarif":  {"--sarif-out", "x.sarif", a, b},
		"-o without sarif":         {"-o", "x.sarif", a, b},
		"both outputs":             {"--sarif", "--sarif-out", "x.sarif", "-o", "y.sarif", a, b},
		"show-unused no workflows": {"--show-unused", a, b},
	} {
		code, _, _ := captureOutErr(t, func() int { return runDiff(args) })
		if code != 2 {
			t.Errorf("%s: code=%d, want 2", name, code)
		}
	}
	code, _, errOut := captureOutErr(t, func() int {
		return runDiff([]string{a, b, "--json"})
	})
	if code != 2 || !strings.Contains(errOut, "flags must come before file arguments") {
		t.Errorf("flags-after-files code=%d stderr=%q, want hint", code, errOut)
	}
	code, _, _ = captureOutErr(t, func() int {
		return runDiff([]string{"--workflows", filepath.Join(dir, "nope"), a, b})
	})
	if code != 2 {
		t.Errorf("explicit unreadable --workflows code=%d, want 2", code)
	}
}

func TestBatchD_DiffWorkflowFailOpenAndShowUnused(t *testing.T) {
	dir := t.TempDir()
	a := writeFP(t, dir, "a.json", fpA)
	b := writeFP(t, dir, "b.json", fpB)
	wfDir := filepath.Join(dir, "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wfDir, "broken.yml"), []byte("jobs: [unclosed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := captureOutErr(t, func() int {
		return runDiff([]string{"--workflows", wfDir, a, b})
	})
	if code != 1 || !strings.Contains(errOut, "could not be parsed") {
		t.Errorf("broken workflow code=%d stderr=%q out=%q, want fail-open 1 + warning", code, errOut, out)
	}
	if !strings.Contains(out, "env:ONLY_CI") {
		t.Errorf("fail-open should show all diffs:\n%s", out)
	}

	// Working workflow using node only: ONLY_CI hidden unless --show-unused.
	if err := os.WriteFile(filepath.Join(wfDir, "broken.yml"), []byte("name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ = captureOutErr(t, func() int {
		return runDiff([]string{"--workflows", wfDir, "--show-unused", "--json", a, b})
	})
	if code != 1 {
		t.Fatalf("show-unused code=%d", code)
	}
	var diffs []map[string]interface{}
	if err := json.Unmarshal([]byte(out), &diffs); err != nil {
		t.Fatalf("show-unused JSON: %v\n%s", err, out)
	}
	hiddenFound := false
	for _, d := range diffs {
		if d["field"] == "env:ONLY_CI" && d["hidden"] == true {
			hiddenFound = true
		}
	}
	if !hiddenFound {
		t.Errorf("show-unused JSON should mark hidden diffs: %s", out)
	}
	if len(diffs) > 0 && diffs[0]["severity"] != "critical" {
		t.Errorf("show-unused output should be sorted critical-first: %s", out)
	}
}

func TestBatchD_DiffIgnoreAndBaselineMode(t *testing.T) {
	dir := t.TempDir()
	a := writeFP(t, dir, "a.json", fpA)
	b := writeFP(t, dir, "b.json", fpB)
	// Ignore typo warning + prefix drop of lockfile diff.
	code, out, errOut := captureOutErr(t, func() int {
		return runDiff([]string{"--ignore", "lockfile,bogus", a, b})
	})
	if code != 1 {
		t.Fatalf("ignore diff code=%d", code)
	}
	if strings.Contains(out, "lockfile:") {
		t.Errorf("--ignore lockfile should drop lockfile diffs:\n%s", out)
	}
	if !strings.Contains(errOut, "bogus") || !strings.Contains(errOut, "matched no differences") {
		t.Errorf("ignore typo should warn: %q", errOut)
	}

	// Baseline mode: labels + staleness naming the file.
	baseDir := filepath.Join(dir, "baselines")
	if err := os.MkdirAll(baseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(fpA, "2026-01-01", "2020-01-01", 1)
	writeFP(t, baseDir, "local.json", old)
	writeFP(t, baseDir, "corrupt.json", "{oops")
	code, out, errOut = captureOutErr(t, func() int {
		return runDiff([]string{"--baseline-dir", baseDir, b})
	})
	if code != 1 {
		t.Fatalf("baseline diff code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "baseline =") {
		t.Errorf("baseline mode should label the baseline side:\n%s", out)
	}
	if !strings.Contains(errOut, "local.json") || !strings.Contains(errOut, "days old") {
		t.Errorf("staleness should name the baseline file: %q", errOut)
	}
	if !strings.Contains(errOut, "corrupt.json") {
		t.Errorf("corrupt baseline candidate should warn: %q", errOut)
	}
	// Two-file diff with an old a: no staleness warning.
	oldA := writeFP(t, dir, "old.json", old)
	_, _, errOut = captureOutErr(t, func() int {
		return runDiff([]string{oldA, b})
	})
	if strings.Contains(errOut, "days old") {
		t.Errorf("staleness must only warn in baseline mode: %q", errOut)
	}
}

func TestBatchD_DiffValidationAndUTF16(t *testing.T) {
	dir := t.TempDir()
	empty := writeFP(t, dir, "empty.json", `{}`)
	b := writeFP(t, dir, "b.json", fpB)
	code, _, errOut := captureOutErr(t, func() int {
		return runDiff([]string{empty, b})
	})
	if code != 2 || !strings.Contains(errOut, "empty.json") || !strings.Contains(errOut, "env_names") {
		t.Errorf("invalid fingerprint code=%d stderr=%q", code, errOut)
	}
	// UTF-16LE fingerprint loads.
	var u16 []byte
	u16 = append(u16, 0xFF, 0xFE)
	for _, r := range fpA {
		u16 = append(u16, byte(r), byte(r>>8))
	}
	u16Path := filepath.Join(dir, "u16.json")
	if err := os.WriteFile(u16Path, u16, 0o644); err != nil {
		t.Fatal(err)
	}
	a := writeFP(t, dir, "a.json", fpA)
	code, _, errOut = captureOutErr(t, func() int {
		return runDiff([]string{u16Path, a})
	})
	if code != 0 {
		t.Errorf("UTF-16 fingerprint diff code=%d stderr=%q, want 0", code, errOut)
	}
}

func TestBatchD_RunDirStatAndServiceEnv(t *testing.T) {
	dir := t.TempDir()
	code, _, _ := captureOutErr(t, func() int {
		return runRun([]string{"--dir", filepath.Join(dir, "missing"), "--", "true"})
	})
	if code != 2 {
		t.Errorf("run missing dir code=%d, want 2", code)
	}
	code, out, errOut := captureOutErr(t, func() int {
		return runRun([]string{"--dir", dir, "--dry-run", "--service", "postgres:16",
			"--service-env", "POSTGRES_PASSWORD=s3cret", "--", "true"})
	})
	if code != 0 {
		t.Fatalf("dry-run code=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "s3cret") || !strings.Contains(out, "-e POSTGRES_PASSWORD") {
		t.Errorf("service-env should be bare-named in dry-run:\n%s", out)
	}
	if !strings.Contains(out, "--network localci-net") || !strings.Contains(out, "--network-alias postgres") {
		t.Errorf("dry-run should show service network:\n%s", out)
	}
}

func TestBatchD_RunWorkflowStepFidelity(t *testing.T) {
	dir := t.TempDir()
	wf := `name: CI
on: [push]
env:
  FROM_WF: wfval
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: Test
        run: echo hello
        working-directory: sub/dir
        shell: sh
        env:
          FROM_STEP: stepval
`
	wfPath := writeFP(t, dir, "ci.yml", wf)
	code, out, errOut := captureOutErr(t, func() int {
		return runRun([]string{"--dir", dir, "--dry-run", "--workflow", wfPath, "--job", "test", "--step", "Test"})
	})
	if code != 0 {
		t.Fatalf("workflow dry-run code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"-w /work/sub/dir", "sh -e -c", "-e FROM_WF", "-e FROM_STEP"} {
		if !strings.Contains(out, want) {
			t.Errorf("workflow dry-run missing %q:\n%s", want, out)
		}
	}
	// Unresolved expression step errors before running.
	bad := strings.Replace(wf, "echo hello", "echo ${{ secrets.TOKEN }}", 1)
	badPath := writeFP(t, dir, "bad.yml", bad)
	code, _, errOut = captureOutErr(t, func() int {
		return runRun([]string{"--dir", dir, "--dry-run", "--workflow", badPath, "--job", "test", "--step", "Test"})
	})
	if code != 2 || !strings.Contains(errOut, "unresolved") {
		t.Errorf("unresolved expression run code=%d stderr=%q, want 2", code, errOut)
	}
}

func TestBatchD_RunNonLinuxFingerprint(t *testing.T) {
	dir := t.TempDir()
	mac := writeFP(t, dir, "mac.json", `{"format_version":1,"os":"darwin","arch":"arm64","captured_at":"2026-01-01T00:00:00Z","env_names":[]}`)
	code, _, errOut := captureOutErr(t, func() int {
		return runRun([]string{"--dir", dir, "--dry-run", "--fingerprint", mac, "--", "true"})
	})
	if code != 2 || !strings.Contains(errOut, "darwin") {
		t.Errorf("non-linux fingerprint run code=%d stderr=%q, want 2 naming darwin", code, errOut)
	}
}
