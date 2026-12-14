package main

import (
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Contract tests for the CCR-1 commands and the CCR-2 error
// channel. The vector fixture is the same file the hermetic
// package tests against (internal/hermetic/testdata).

func captureStderr(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	return func() string {
		_ = w.Close()
		os.Stderr = old
		data, _ := io.ReadAll(r)
		return string(data)
	}
}

func lastErrorLine(t *testing.T, stderr string) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimRight(stderr, "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.HasPrefix(last, "localci-error: ") {
		t.Fatalf("last stderr line is not a localci-error line: %q\nfull stderr:\n%s", last, stderr)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(last, "localci-error: ")), &payload); err != nil {
		t.Fatalf("error line is not valid JSON: %v", err)
	}
	return payload
}

func TestFingerprintHashJSONVector(t *testing.T) {
	data, err := os.ReadFile("internal/hermetic/testdata/cache-key-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		FingerprintVectors []struct {
			Name        string          `json:"name"`
			Fingerprint json.RawMessage `json:"fingerprint"`
			Hash        string          `json:"hash"`
		} `json:"fingerprint_vectors"`
	}
	if err := json.Unmarshal(data, &vec); err != nil {
		t.Fatal(err)
	}
	for _, v := range vec.FingerprintVectors {
		out, err := fingerprintHashJSON(v.Fingerprint)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		var resp struct {
			SchemaVersion   string `json:"schema_version"`
			FingerprintHash string `json:"fingerprint_hash"`
			CanonicalJSON   string `json:"canonical_json"`
		}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.SchemaVersion != "1.0" || resp.FingerprintHash != v.Hash || resp.CanonicalJSON == "" {
			t.Errorf("%s: resp = %+v, want hash %s", v.Name, resp, v.Hash)
		}
	}
	if _, err := fingerprintHashJSON([]byte("null")); err == nil {
		t.Error("null fingerprint should error")
	}
	if _, err := fingerprintHashJSON([]byte("{")); err == nil {
		t.Error("malformed fingerprint should error")
	}
}

func TestCacheKeyJSONVectors(t *testing.T) {
	data, err := os.ReadFile("internal/hermetic/testdata/cache-key-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		CacheKeyVectors []struct {
			Name            string            `json:"name"`
			FingerprintHash string            `json:"fingerprint_hash"`
			Job             string            `json:"job"`
			Command         []string          `json:"command"`
			Script          bool              `json:"script"`
			Image           string            `json:"image"`
			Inputs          map[string]string `json:"inputs"`
			EnvAssignments  []string          `json:"env_assignments"`
			Services        []string          `json:"services"`
			KeyMaterialJSON string            `json:"key_material_json"`
			CacheKey        string            `json:"cache_key"`
		} `json:"cache_key_vectors"`
		FingerprintVectors []struct {
			Fingerprint json.RawMessage `json:"fingerprint"`
			Hash        string          `json:"hash"`
		} `json:"fingerprint_vectors"`
	}
	if err := json.Unmarshal(data, &vec); err != nil {
		t.Fatal(err)
	}
	for _, v := range vec.CacheKeyVectors {
		req, _ := json.Marshal(map[string]any{
			"fingerprint_hash": v.FingerprintHash,
			"job":              v.Job,
			"command":          v.Command,
			"script":           v.Script,
			"image":            v.Image,
			"inputs":           v.Inputs,
			"env_assignments":  v.EnvAssignments,
			"services":         v.Services,
		})
		out, err := cacheKeyJSON(req)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		var resp cacheKeyResponse
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatal(err)
		}
		if resp.CacheKey != v.CacheKey || resp.KeyMaterialJSON != v.KeyMaterialJSON {
			t.Errorf("%s: key/material mismatch:\n got %s %s\nwant %s %s",
				v.Name, resp.CacheKey, resp.KeyMaterialJSON, v.CacheKey, v.KeyMaterialJSON)
		}
		if resp.SchemaVersion != "1.0" {
			t.Errorf("%s: schema_version = %q", v.Name, resp.SchemaVersion)
		}
	}
	// Fingerprint-object form: hash derived from the object.
	fpVec := vec.FingerprintVectors[0]
	req, _ := json.Marshal(map[string]any{
		"fingerprint": json.RawMessage(fpVec.Fingerprint),
		"job":         "test",
		"command":     []string{"go", "test"},
	})
	out, err := cacheKeyJSON(req)
	if err != nil {
		t.Fatal(err)
	}
	var resp cacheKeyResponse
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.FingerprintHash != fpVec.Hash {
		t.Errorf("derived fingerprint hash = %s, want %s", resp.FingerprintHash, fpVec.Hash)
	}
	if _, err := cacheKeyJSON([]byte(`{"job":"x"}`)); err == nil {
		t.Error("request without fingerprint should error")
	}
}

func TestCacheInputsJSONCollectsTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "main.go")
	out, err := cacheInputsJSON(dir, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		SchemaVersion string            `json:"schema_version"`
		Inputs        map[string]string `json:"inputs"`
		TreeHash      string            `json:"tree_hash"`
		Git           bool              `json:"git"`
	}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Git || resp.TreeHash == "" {
		t.Errorf("git/tree_hash = %v/%q, want git tree hash", resp.Git, resp.TreeHash)
	}
	if _, ok := resp.Inputs["main.go"]; !ok {
		t.Errorf("inputs missing main.go: %v", resp.Inputs)
	}
	// collect form of cache-key agrees with cache-inputs.
	req, _ := json.Marshal(map[string]any{
		"fingerprint_hash": "abc",
		"job":              "test",
		"command":          []string{"go", "test"},
		"collect":          map[string]any{"dir": dir},
	})
	keyOut, err := cacheKeyJSON(req)
	if err != nil {
		t.Fatal(err)
	}
	var keyResp cacheKeyResponse
	if err := json.Unmarshal([]byte(keyOut), &keyResp); err != nil {
		t.Fatal(err)
	}
	if keyResp.CacheKey == "" || !strings.Contains(keyResp.KeyMaterialJSON, "main.go") {
		t.Errorf("collect cache-key = %+v, want main.go in material", keyResp)
	}
}

func TestErrorJSONUsageError(t *testing.T) {
	dir := t.TempDir()
	// Without the flag: no error line, exit 2.
	done := captureStderr(t)
	code := runRun([]string{"--dir", dir, "--image", "ubuntu@sha256:XYZ", "--dry-run", "--", "echo", "hi"})
	plain := done()
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	if strings.Contains(plain, "localci-error:") {
		t.Fatalf("error line emitted without opt-in:\n%s", plain)
	}
	// With the flag: same stderr plus one final error line.
	done = captureStderr(t)
	code = runRun([]string{"--dir", dir, "--image", "ubuntu@sha256:XYZ", "--dry-run", "--error-json", "--", "echo", "hi"})
	withFlag := done()
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	payload := lastErrorLine(t, withFlag)
	if payload["kind"] != errKindUsage || payload["exit_code"] != float64(2) {
		t.Errorf("payload = %v, want usage_error/2", payload)
	}
	if _, ok := payload["command_exit_code"]; ok {
		t.Errorf("usage error must not carry command_exit_code: %v", payload)
	}
	// Byte-identical apart from the appended line.
	trimmed := strings.TrimSuffix(withFlag, withFlag[strings.LastIndex(withFlag, "localci-error:"):])
	if trimmed != plain {
		t.Errorf("stderr changed beyond the appended line:\nplain:\n%s\nwith flag:\n%s", plain, withFlag)
	}
}

func TestErrorJSONCommandExit2(t *testing.T) {
	// Fake docker: bash probe succeeds, the job exits 2. The
	// process exit stays 2, but the error line must classify it
	// as executed_command_failed with command_exit_code 2 —
	// the ambiguity CCR-2 exists to remove.
	installFakeDocker(t, "#!/bin/sh\ncase \"$*\" in *\"command -v bash\"*) exit 0;; esac\nexit 2\n")
	dir := t.TempDir()
	done := captureStderr(t)
	code := runRun([]string{"--dir", dir, "--error-json", "--", "make", "test"})
	stderr := done()
	if code != 2 {
		t.Fatalf("code = %d, want 2 (container exit passthrough)", code)
	}
	payload := lastErrorLine(t, stderr)
	if payload["kind"] != errKindCommand {
		t.Errorf("kind = %v, want %s\nstderr:\n%s", payload["kind"], errKindCommand, stderr)
	}
	if payload["command_exit_code"] != float64(2) || payload["exit_code"] != float64(2) {
		t.Errorf("payload = %v, want exit_code 2 and command_exit_code 2", payload)
	}
}

func TestErrorJSONInfraAndEnvOptIn(t *testing.T) {
	// No docker on PATH: infra failure, exit 2.
	dir := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	t.Setenv("LOCALCI_ERROR_JSON", "1")
	done := captureStderr(t)
	code := runRun([]string{"--dir", dir, "--", "make", "test"})
	stderr := done()
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	payload := lastErrorLine(t, stderr)
	if payload["kind"] != errKindInfra {
		t.Errorf("kind = %v, want %s\nstderr:\n%s", payload["kind"], errKindInfra, stderr)
	}
}

func TestErrorJSONReplayUsage(t *testing.T) {
	dir := t.TempDir()
	done := captureStderr(t)
	code := runReplay([]string{"--dir", dir, "--error-json"})
	stderr := done()
	if code != 2 {
		t.Fatalf("code = %d, want 2", code)
	}
	payload := lastErrorLine(t, stderr)
	if payload["kind"] != errKindUsage {
		t.Errorf("kind = %v, want %s", payload["kind"], errKindUsage)
	}
}

func TestCommandFailureClassification(t *testing.T) {
	if f := commandFailure(0, 2, "x"); f != nil {
		t.Errorf("final 0 must not be a failure: %+v", f)
	}
	f := commandFailure(2, 2, "command exited 2")
	if f == nil || f.kind != errKindCommand || f.cmdExit == nil || *f.cmdExit != 2 {
		t.Errorf("commandFailure(2,2) = %+v", f)
	}
	// Quarantine-excused: final 0, command 1 -> no failure line.
	if f := commandFailure(0, 1, "x"); f != nil {
		t.Errorf("quarantine-excused run must not emit failure: %+v", f)
	}
}
