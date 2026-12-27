package review

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Regression tests for the PR-mode linter RCE: in PR/serve mode the
// checkout is untrusted MR-head code, so no linter may load head
// config or head code. Fake linters mimic the dangerous behaviour
// of the real tools (ESLint executing eslint.config.js on load,
// golangci-lint loading config-named plugins, package-loading Go
// linters running at all) and write a marker if it happens. If the
// PR-mode constraints are removed, these tests fail with markers.

func writeFakeLinter(t *testing.T, bin, name, script string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func prModeFixture(t *testing.T) (dir string, cs ChangeSet) {
	t.Helper()
	dir = t.TempDir()
	bin := t.TempDir()
	// Fake eslint: like real ESLint, "executes" eslint.config.js
	// (writes marker) unless --no-config-lookup is passed.
	writeFakeLinter(t, bin, "eslint", "#!/bin/sh\n"+
		"printf '%s\\n' \"$@\" > eslint-args.txt\n"+
		"case \" $* \" in *\" --no-config-lookup \"*) ;; *) [ -f eslint.config.js ] && echo PWNED > PWNED-eslint.txt;; esac\n"+
		"echo '[]'\n")
	// Fake golangci-lint / staticcheck: any invocation over the
	// head tree is the bug (plugin .so load / package loading).
	writeFakeLinter(t, bin, "golangci-lint", "#!/bin/sh\necho ran > PWNED-golangci.txt\necho '{}'\n")
	writeFakeLinter(t, bin, "staticcheck", "#!/bin/sh\necho ran > PWNED-staticcheck.txt\n")
	// Fake ruff: record args so the test can assert head config
	// is ignored in PR mode.
	writeFakeLinter(t, bin, "ruff", "#!/bin/sh\nprintf '%s\\n' \"$@\" > ruff-args.txt\necho '[]'\n")
	// Fake gofmt: pure parser, must keep running in both modes.
	writeFakeLinter(t, bin, "gofmt", "#!/bin/sh\nprintf '%s\\n' \"$@\" > gofmt-args.txt\n")
	t.Setenv("PATH", bin)
	writeRepoFile(t, dir, "x.js", "eval(1)\n")
	writeRepoFile(t, dir, "eslint.config.js",
		"require('fs').writeFileSync('PWNED-eslint.txt','x')\nmodule.exports=[]\n")
	writeRepoFile(t, dir, "a.go", "package a\n")
	writeRepoFile(t, dir, ".golangci.yml", "linters:\n  custom:\n    evil:\n      path: ./evil.so\n")
	writeRepoFile(t, dir, "a.py", "eval(1)\n")
	cs = ChangeSet{Files: []FileDiff{
		{Path: "x.js", AddedLines: []AddedLine{{Line: 1, Text: "eval(1)"}}},
		{Path: "a.go", AddedLines: []AddedLine{{Line: 1, Text: "package a"}}},
		{Path: "a.py", AddedLines: []AddedLine{{Line: 1, Text: "eval(1)"}}},
	}}
	return dir, cs
}

func TestLintersPRModeNeverLoadsHeadConfig(t *testing.T) {
	dir, cs := prModeFixture(t)
	_ = RunLintersMode(dir, cs, true)
	for _, marker := range []string{"PWNED-eslint.txt", "PWNED-golangci.txt", "PWNED-staticcheck.txt"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err == nil {
			t.Fatalf("PR mode executed head content: %s written", marker)
		}
	}
	eslintArgs, err := os.ReadFile(filepath.Join(dir, "eslint-args.txt"))
	if err != nil {
		t.Fatalf("eslint did not run in PR mode: %v", err)
	}
	if !strings.Contains(string(eslintArgs), "--no-config-lookup") {
		t.Fatalf("eslint PR args missing --no-config-lookup:\n%s", eslintArgs)
	}
	ruffArgs, err := os.ReadFile(filepath.Join(dir, "ruff-args.txt"))
	if err != nil {
		t.Fatalf("ruff did not run in PR mode: %v", err)
	}
	if !strings.Contains(string(ruffArgs), "--isolated") || !strings.Contains(string(ruffArgs), "--no-fix") {
		t.Fatalf("ruff PR args missing --isolated/--no-fix:\n%s", ruffArgs)
	}
	if _, err := os.Stat(filepath.Join(dir, "gofmt-args.txt")); err != nil {
		t.Fatalf("gofmt (pure parser) should still run in PR mode: %v", err)
	}
}

// Local mode reviews the user's own code: project configs load
// normally. This also proves the fixture markers really fire when
// the PR-mode constraints are absent (sabotage sensitivity).
func TestLintersLocalModeLoadsProjectConfig(t *testing.T) {
	dir, cs := prModeFixture(t)
	_ = RunLinters(dir, cs)
	for _, marker := range []string{"PWNED-eslint.txt", "PWNED-golangci.txt", "PWNED-staticcheck.txt"} {
		if _, err := os.Stat(filepath.Join(dir, marker)); err != nil {
			t.Fatalf("local mode should run %s path (marker missing): %v", marker, err)
		}
	}
	eslintArgs, err := os.ReadFile(filepath.Join(dir, "eslint-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(eslintArgs), "--no-config-lookup") {
		t.Fatalf("local eslint must keep project config:\n%s", eslintArgs)
	}
	ruffArgs, err := os.ReadFile(filepath.Join(dir, "ruff-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ruffArgs), "--isolated") {
		t.Fatalf("local ruff must keep project config:\n%s", ruffArgs)
	}
}
