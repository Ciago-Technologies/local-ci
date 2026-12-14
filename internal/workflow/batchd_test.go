package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeWF(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBatchD_EnvReferenceScanning(t *testing.T) {
	dir := t.TempDir()
	writeWF(t, dir, "ci.yml", `name: CI
on: [push]
env:
  DERIVED: $BASE_VAR
  OTHER: ${{ vars.VAR_REF }}
jobs:
  test:
    runs-on: ubuntu-latest
    if: ${{ env.JOB_IF_VAR == 'x' }}
    steps:
      - uses: actions/some-action@v1
        with:
          token: ${{ secrets.WITH_SECRET }}
          plain: $WITH_VAR
          bracket: ${{ env['BRACKET_VAR'] }}
      - name: Run
        if: ${{ secrets.IF_SECRET != '' }}
        run: |
          echo $FOO ${BAR} ${BAZ:-def} ${{ env.EXPR_ENV }} ${{ secrets.EXPR_SECRET }} ${{ vars.EXPR_VAR }}
`)
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Found {
		t.Fatalf("Found=false, warnings=%v", u.Warnings)
	}
	for _, name := range []string{
		"DERIVED", "BASE_VAR", "OTHER", "VAR_REF", "JOB_IF_VAR",
		"WITH_SECRET", "WITH_VAR", "BRACKET_VAR", "IF_SECRET",
		"FOO", "BAR", "BAZ", "EXPR_ENV", "EXPR_SECRET", "EXPR_VAR",
	} {
		if !u.UsedEnv(name) {
			t.Errorf("env %s not marked used (env=%v)", name, u.Env)
		}
	}
	if u.UsedEnv("UNUSED_VAR") {
		t.Error("UNUSED_VAR marked used")
	}
}

func TestBatchD_RuntimeAndToolHeuristics(t *testing.T) {
	dir := t.TempDir()
	writeWF(t, dir, "ci.yml", `name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: |
          python3 -m pytest
          deno run main.ts
          yarn install
          pnpm test
          bundle exec rake
          ruby script.rb
          dotnet build
          bunx tsc
          make build
          docker buildx build .
          git status
          gcc -o app main.c
          curl -fsSL https://example.com
`)
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rt := range []string{"python", "deno", "node", "ruby", "dotnet", "bun"} {
		if !u.UsedRuntime(rt) {
			t.Errorf("runtime %s not used (runtimes=%v)", rt, u.Runtimes)
		}
	}
	for _, tool := range []string{"make", "docker", "git", "gcc", "curl"} {
		if !u.UsedTool(tool) {
			t.Errorf("tool %s not used (tools=%v)", tool, u.Tools)
		}
	}
	if _, ok := u.Runtimes["make"]; ok {
		t.Error("make must be a tool, not a runtime")
	}
	if _, ok := u.Runtimes["docker"]; ok {
		t.Error("docker must be a tool, not a runtime")
	}
}

func TestBatchD_DockerActionImpliesDockerTool(t *testing.T) {
	dir := t.TempDir()
	writeWF(t, dir, "ci.yml", "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/build-push-action@v5\n      - run: echo hi\n")
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !u.UsedTool("docker") {
		t.Errorf("docker/build-push-action should imply docker tool, tools=%v", u.Tools)
	}
}

func TestBatchD_FailOpenMatrix(t *testing.T) {
	// Empty dir: no workflows at all.
	u, err := ParseDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if u.Found || !u.UsedRuntime("go") || !u.UsedEnv("ANY") {
		t.Errorf("empty dir should fail open: Found=%v", u.Found)
	}
	if len(u.Warnings) == 0 {
		t.Error("empty dir should warn")
	}

	// Broken file: warning + fail-open.
	dir := t.TempDir()
	writeWF(t, dir, "broken.yml", "jobs: [unclosed\n")
	u, err = ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if u.Found {
		t.Error("broken workflow: Found should be false")
	}
	joined := strings.Join(u.Warnings, " ")
	if !strings.Contains(joined, "broken.yml") || !strings.Contains(joined, "could not be parsed") {
		t.Errorf("broken workflow warnings = %v", u.Warnings)
	}
	if !u.UsedRuntime("node") {
		t.Error("broken workflow should fail open")
	}

	// Broken + good: partial parse still fails open.
	writeWF(t, dir, "good.yml", "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: npm test\n")
	u, err = ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if u.Found {
		t.Error("partial parse: Found should be false (never hide on partial knowledge)")
	}

	// No jobs / jobs without steps.
	dir2 := t.TempDir()
	writeWF(t, dir2, "ci.yml", "name: CI\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n")
	u, err = ParseDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if u.Found || !u.UsedEnv("X") {
		t.Errorf("job without steps should fail open: Found=%v warnings=%v", u.Found, u.Warnings)
	}
}

func TestBatchD_ReusableWorkflows(t *testing.T) {
	// External reusable: unknown usage, fail-open runtimes/env.
	dir := t.TempDir()
	writeWF(t, dir, "ci.yml", `name: CI
on: [push]
jobs:
  call:
    uses: owner/repo/.github/workflows/reuse.yml@v1
  test:
    runs-on: ubuntu-latest
    steps:
      - run: npm test
`)
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Found {
		t.Fatalf("Found=false warnings=%v", u.Warnings)
	}
	if !u.ReusableUnknown {
		t.Error("external reusable should mark ReusableUnknown")
	}
	if !u.UsedRuntime("go") || !u.UsedEnv("WHATEVER") {
		t.Error("reusable unknown: runtimes/env must fail open")
	}

	// Same-repo reusable that was parsed: known usage.
	dir2 := t.TempDir()
	writeWF(t, dir2, "reuse.yml", `name: Reuse
on: workflow_call
jobs:
  inner:
    runs-on: ubuntu-latest
    steps:
      - run: go test ./...
`)
	writeWF(t, dir2, "ci.yml", `name: CI
on: [push]
jobs:
  call:
    uses: ./.github/workflows/reuse.yml
`)
	u, err = ParseDir(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if u.ReusableUnknown {
		t.Errorf("parsed same-repo reusable should be known, warnings=%v", u.Warnings)
	}
	if !u.UsedRuntime("go") {
		t.Error("reusable workflow's go usage should be recorded")
	}
	if u.UsedRuntime("node") {
		t.Error("node should not be used")
	}
}

func TestBatchD_FindStepEnvMergeWorkdirShell(t *testing.T) {
	dir := t.TempDir()
	file := writeWF(t, dir, "ci.yml", `name: CI
on: [push]
env:
  A: wf
  B: wf
  C: wf
defaults:
  run:
    working-directory: wfdir
    shell: bash
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      B: job
      C: job
    defaults:
      run:
        working-directory: jobdir
    steps:
      - name: Full
        run: echo hi
        working-directory: stepdir
        shell: sh
        env:
          C: step
          COUNT: 42
          FLAG: true
          RATIO: 1.5
          BAD: [1, 2]
      - name: JobDir
        run: echo hi
  other:
    runs-on: ubuntu-latest
    steps:
      - name: WfDir
        run: echo hi
`)
	info, err := FindStep(file, "test", "Full")
	if err != nil {
		t.Fatal(err)
	}
	wantEnv := map[string]string{"A": "wf", "B": "job", "C": "step", "COUNT": "42", "FLAG": "true", "RATIO": "1.5"}
	for k, v := range wantEnv {
		if info.Step.Env[k] != v {
			t.Errorf("env %s = %q, want %q (all %v)", k, info.Step.Env[k], v, info.Step.Env)
		}
	}
	if _, ok := info.Step.Env["BAD"]; ok {
		t.Error("non-scalar env BAD should be skipped")
	}
	if !strings.Contains(strings.Join(info.Step.Warnings, " "), "BAD") {
		t.Errorf("non-scalar env should warn, warnings=%v", info.Step.Warnings)
	}
	if info.Step.WorkingDirectory != "stepdir" {
		t.Errorf("workdir = %q, want stepdir", info.Step.WorkingDirectory)
	}
	if info.Step.Shell != "sh" {
		t.Errorf("shell = %q, want sh", info.Step.Shell)
	}
	info, err = FindStep(file, "test", "JobDir")
	if err != nil {
		t.Fatal(err)
	}
	if info.Step.WorkingDirectory != "jobdir" {
		t.Errorf("workdir = %q, want jobdir (job defaults)", info.Step.WorkingDirectory)
	}
	if info.Step.Shell != "bash" {
		t.Errorf("shell = %q, want bash (workflow defaults)", info.Step.Shell)
	}
	info, err = FindStep(file, "other", "WfDir")
	if err != nil {
		t.Fatal(err)
	}
	if info.Step.WorkingDirectory != "wfdir" {
		t.Errorf("workdir = %q, want wfdir (workflow defaults)", info.Step.WorkingDirectory)
	}
}

func TestBatchD_FindStepExpressionsAndMatrix(t *testing.T) {
	dir := t.TempDir()
	file := writeWF(t, dir, "ci.yml", `name: CI
on: [push]
jobs:
  single:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node-version: [20]
    steps:
      - name: Echo
        run: echo node ${{ matrix.node-version }}
  excluded:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [20, 22]
        exclude:
          - node: 22
    steps:
      - name: Echo
        run: echo node ${{ matrix.node }}
  multi:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        node: [20, 22]
    steps:
      - name: Echo
        run: echo node ${{ matrix.node }}
  secret:
    runs-on: ubuntu-latest
    steps:
      - name: Echo
        run: echo ${{ secrets.TOKEN }} and ${{ github.sha }}
`)
	info, err := FindStep(file, "single", "Echo")
	if err != nil {
		t.Fatal(err)
	}
	if info.Step.Run != "echo node 20" {
		t.Errorf("matrix substitution = %q, want 'echo node 20'", info.Step.Run)
	}
	info, err = FindStep(file, "excluded", "Echo")
	if err != nil {
		t.Fatal(err)
	}
	if info.Step.Run != "echo node 20" {
		t.Errorf("exclude matrix substitution = %q", info.Step.Run)
	}
	if _, err := FindStep(file, "multi", "Echo"); err == nil ||
		!strings.Contains(err.Error(), "unresolved") || !strings.Contains(err.Error(), "matrix.node") {
		t.Errorf("multi-value matrix should error listing the expression: %v", err)
	}
	if _, err := FindStep(file, "secret", "Echo"); err == nil ||
		!strings.Contains(err.Error(), "secrets.TOKEN") || !strings.Contains(err.Error(), "github.sha") {
		t.Errorf("secret expressions should error listing them: %v", err)
	}
}

func TestBatchD_FindStepErrors(t *testing.T) {
	dir := t.TempDir()
	file := writeWF(t, dir, "ci.yml", `name: CI
on: [push]
jobs:
  dup:
    runs-on: ubuntu-latest
    steps:
      - name: Test
        run: echo one
      - name: Test
        run: echo two
  main:
    runs-on: ubuntu-latest
    steps:
      - run: npm test --watch
      - name: Blank
        run: '   '
  call:
    uses: ./.github/workflows/reuse.yml
`)
	if _, err := FindStep(file, "dup", "Test"); err == nil ||
		!strings.Contains(err.Error(), "duplicate") || !strings.Contains(err.Error(), "Test") {
		t.Errorf("duplicate steps should error listing them: %v", err)
	}
	if _, err := FindStep(file, "main", "Nope"); err == nil ||
		!strings.Contains(err.Error(), "available steps") || !strings.Contains(err.Error(), "run: npm test") {
		t.Errorf("step-not-found should list available steps incl run: prefixes: %v", err)
	}
	if _, err := FindStep(file, "main", "Blank"); err == nil ||
		!strings.Contains(err.Error(), "no `run:`") {
		t.Errorf("whitespace-only run should error as no run: %v", err)
	}
	if _, err := FindStep(file, "call", "Anything"); err == nil ||
		!strings.Contains(err.Error(), "reusable-workflow") {
		t.Errorf("reusable job error should say so: %v", err)
	}
}

func TestBatchD_FindStepServiceEnvExpressions(t *testing.T) {
	dir := t.TempDir()
	file := writeWF(t, dir, "ci.yml", `name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16
        env:
          POSTGRES_PASSWORD: ${{ secrets.PG_PASS }}
          PGDATA: $PG_HOME/data
    steps:
      - name: Test
        run: echo hi
`)
	info, err := FindStep(file, "test", "Test")
	if err != nil {
		t.Fatal(err)
	}
	if len(info.ServiceDefs) != 1 {
		t.Fatalf("ServiceDefs = %v", info.ServiceDefs)
	}
	def := info.ServiceDefs[0]
	if _, ok := def.Env["POSTGRES_PASSWORD"]; ok {
		t.Error("secret expression service env must be skipped")
	}
	if len(def.SkippedEnv) != 1 || def.SkippedEnv[0] != "POSTGRES_PASSWORD" {
		t.Errorf("SkippedEnv = %v", def.SkippedEnv)
	}
	// ParseDir records the referenced secret name as used.
	u, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !u.UsedEnv("PG_PASS") || !u.UsedEnv("PG_HOME") {
		t.Errorf("service env refs should mark env used: %v", u.Env)
	}
}

func TestBatchD_NilUsageGuards(t *testing.T) {
	var u *Usage
	if u.RunsOnLabels() != nil {
		t.Error("nil Usage RunsOnLabels should be nil")
	}
	if !u.UsedRuntime("go") || !u.UsedEnv("X") || !u.UsedTool("git") || !u.UsedService("db") {
		t.Error("nil Usage should fail open")
	}
	if u.HasWorkflows() || u.HasServices() {
		t.Error("nil Usage Has* should be false")
	}
}
