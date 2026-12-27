package main

// Contract commands (CCR-1) and the structured error channel
// (CCR-2) — the Phase 0 binary-invocation surface the platform
// runner relies on. Everything here is additive: no existing
// flag, output, or exit code changes. Payloads carry
// schema_version "1.0" and are documented in docs/CONTRACTS.md.

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
	"github.com/Ciago-Technologies/local-ci/internal/hermetic"
)

const contractSchemaVersion = "1.0"

// ---------- CCR-2: structured error channel ----------

const (
	errKindUsage   = "usage_error"
	errKindInfra   = "infra_failure"
	errKindCommand = "executed_command_failed"
)

// failureInfo classifies a failed run/replay for the optional
// structured error line. cmdExit is the executed command's real
// exit code (kind == executed_command_failed only) — the field
// that removes the exit-code-2 ambiguity at the source.
type failureInfo struct {
	kind    string
	cmdExit *int
	msg     string
}

func cmdExitPtr(code int) *int { return &code }

// commandFailure classifies a completed execution: nil when the
// final exit code is 0 (success, incl. quarantine-excused runs),
// else executed_command_failed carrying the command's real exit
// code — distinct from the process exit code when quarantine or
// caching intervened.
func commandFailure(finalCode, cmdExit int, msg string) *failureInfo {
	if finalCode == 0 {
		return nil
	}
	return &failureInfo{kind: errKindCommand, cmdExit: cmdExitPtr(cmdExit), msg: msg}
}

// errorReporter emits the opt-in final stderr line
// `localci-error: {json}` (CCR-2). When disabled it emits
// nothing and command output is byte-identical to before.
type errorReporter struct{ enabled bool }

// newErrorReporter decides enablement before flag parsing (so
// parse failures can still emit): --error-json in args, or
// LOCALCI_ERROR_JSON=1|true in the environment.
func newErrorReporter(args []string) errorReporter {
	if v := os.Getenv("LOCALCI_ERROR_JSON"); v == "1" || v == "true" {
		return errorReporter{enabled: true}
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--error-json" {
			return errorReporter{enabled: true}
		}
		if v, ok := strings.CutPrefix(a, "--error-json="); ok && v != "false" && v != "0" {
			return errorReporter{enabled: true}
		}
	}
	return errorReporter{}
}

func (r errorReporter) emit(fail *failureInfo, exitCode int) {
	if !r.enabled || fail == nil {
		return
	}
	payload := struct {
		SchemaVersion   string `json:"schema_version"`
		Kind            string `json:"kind"`
		ExitCode        int    `json:"exit_code"`
		CommandExitCode *int   `json:"command_exit_code,omitempty"`
		Message         string `json:"message"`
	}{
		SchemaVersion:   contractSchemaVersion,
		Kind:            fail.kind,
		ExitCode:        exitCode,
		CommandExitCode: fail.cmdExit,
		Message:         fail.msg,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	fmt.Fprintf(os.Stderr, "localci-error: %s\n", data)
}

// ---------- CCR-1: fingerprint hash ----------

func runFingerprintCmd(args []string) int {
	if len(args) < 1 || args[0] != "hash" {
		fmt.Fprintln(os.Stderr, "localci fingerprint: usage: localci fingerprint hash [--fingerprint FILE] [FILE]")
		return 2
	}
	fs := flag.NewFlagSet("fingerprint hash", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fpPath := fs.String("fingerprint", "", "fingerprint JSON file (default: positional FILE, else stdin)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	path := *fpPath
	if path == "" && fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	var data []byte
	var err error
	if path == "" || path == "-" {
		data, err = io.ReadAll(io.LimitReader(os.Stdin, fingerprint.MaxFingerprintBytes+1))
		if err == nil && len(data) > fingerprint.MaxFingerprintBytes {
			err = fmt.Errorf("fingerprint input exceeds %d bytes", fingerprint.MaxFingerprintBytes)
		}
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci fingerprint hash: %v\n", err)
		return 2
	}
	out, err := fingerprintHashJSON(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci fingerprint hash: %v\n", err)
		return 2
	}
	fmt.Println(out)
	return 0
}

// parseFingerprintBytes decodes fingerprint JSON for hashing.
// Unlike ParseFingerprint it does not require the capture-time
// fields: hashing must work for any fingerprint Hash accepts,
// including older captures. Empty and JSON-null inputs are
// rejected — they are never valid fingerprints.
func parseFingerprintBytes(data []byte) (*fingerprint.Fingerprint, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("empty fingerprint input")
	}
	var fp fingerprint.Fingerprint
	if err := fp.UnmarshalJSON(data); err != nil {
		return nil, fmt.Errorf("parsing fingerprint: %w", err)
	}
	return &fp, nil
}

func fingerprintHashJSON(data []byte) (string, error) {
	fp, err := parseFingerprintBytes(data)
	if err != nil {
		return "", err
	}
	hash, err := fingerprint.Hash(fp)
	if err != nil {
		return "", err
	}
	canon, err := fingerprint.CanonicalJSON(fp)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(struct {
		SchemaVersion   string `json:"schema_version"`
		FingerprintHash string `json:"fingerprint_hash"`
		CanonicalJSON   string `json:"canonical_json"`
	}{contractSchemaVersion, hash, string(canon)})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ---------- CCR-1: cache-inputs ----------

func runCacheInputs(args []string) int {
	fs := flag.NewFlagSet("cache-inputs", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dir := fs.String("dir", ".", "repo directory whose inputs are collected")
	workflowFile := fs.String("workflow", "", "workflow file (fallback input source outside git)")
	var globs envFlag
	fs.Var(&globs, "cache-inputs", "glob of extra files the result depends on (relative to --dir, ** supported); repeatable")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	out, err := cacheInputsJSON(*dir, *workflowFile, []string(globs))
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci cache-inputs: %v\n", err)
		return 2
	}
	fmt.Println(out)
	return 0
}

// cacheInputsJSON collects the input set exactly as
// `run --cache` does (CollectInputsDetailed semantics, default
// cache dir excluded) and renders it as contract JSON.
func cacheInputsJSON(dir, workflowFile string, globs []string) (string, error) {
	if info, err := os.Stat(dir); err != nil {
		return "", fmt.Errorf("cannot collect inputs in %s: %w", dir, err)
	} else if !info.IsDir() {
		return "", fmt.Errorf("cannot collect inputs in %s: not a directory", dir)
	}
	fp, err := fingerprint.Capture(dir)
	if err != nil {
		return "", fmt.Errorf("fingerprint capture failed: %w", err)
	}
	cdir := filepath.Join(dir, ".localci", "cache")
	res, err := hermetic.CollectInputsDetailed(dir, fp, workflowFile, globs, []string{cdir}, nil)
	if err != nil {
		return "", err
	}
	inputs := res.Inputs
	if inputs == nil {
		inputs = map[string]string{}
	}
	treeHash := ""
	dirty := false
	if res.Git {
		treeHash = hermetic.TreeHash(inputs)
		if d, derr := hermetic.GitDirty(dir, []string{cdir}, nil); derr == nil {
			dirty = d
		}
	}
	warnings := res.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	out, err := json.Marshal(struct {
		SchemaVersion string            `json:"schema_version"`
		Inputs        map[string]string `json:"inputs"`
		TreeHash      string            `json:"tree_hash,omitempty"`
		Git           bool              `json:"git"`
		Dirty         bool              `json:"dirty"`
		Warnings      []string          `json:"warnings"`
	}{contractSchemaVersion, inputs, treeHash, res.Git, dirty, warnings})
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ---------- CCR-1: cache-key ----------

type cacheKeyRequest struct {
	FingerprintHash string            `json:"fingerprint_hash"`
	Fingerprint     json.RawMessage   `json:"fingerprint"`
	Job             string            `json:"job"`
	Command         []string          `json:"command"`
	Script          bool              `json:"script"`
	Image           string            `json:"image"`
	Inputs          map[string]string `json:"inputs"`
	Collect         *struct {
		Dir      string   `json:"dir"`
		Workflow string   `json:"workflow"`
		Globs    []string `json:"globs"`
	} `json:"collect"`
	EnvAssignments []string `json:"env_assignments"`
	Services       []string `json:"services"`
	// Optional key-context fields (additive): when present they
	// join the key material; when absent the material is
	// byte-identical to the original contract.
	WorkDir       string   `json:"workdir,omitempty"`
	Shell         string   `json:"shell,omitempty"`
	ServiceDetail []string `json:"service_detail,omitempty"`
}

func runCacheKey(args []string) int {
	fs := flag.NewFlagSet("cache-key", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, fingerprint.MaxFingerprintBytes+1))
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci cache-key: %v\n", err)
		return 2
	}
	out, err := cacheKeyJSON(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "localci cache-key: %v\n", err)
		return 2
	}
	fmt.Println(out)
	return 0
}

func cacheKeyJSON(data []byte) (string, error) {
	var req cacheKeyRequest
	if err := json.Unmarshal(data, &req); err != nil {
		return "", fmt.Errorf("parsing cache-key request: %w", err)
	}
	resp, err := computeCacheKey(req)
	if err != nil {
		return "", err
	}
	out, err := json.Marshal(resp)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

type cacheKeyResponse struct {
	SchemaVersion   string   `json:"schema_version"`
	CacheKey        string   `json:"cache_key"`
	FingerprintHash string   `json:"fingerprint_hash"`
	EnvHashes       []string `json:"env_hashes"`
	EnvHash         string   `json:"env_hash"`
	KeyMaterialJSON string   `json:"key_material_json"`
}

func computeCacheKey(req cacheKeyRequest) (cacheKeyResponse, error) {
	fpHash := req.FingerprintHash
	var fp *fingerprint.Fingerprint
	if len(req.Fingerprint) > 0 {
		parsed, err := parseFingerprintBytes(req.Fingerprint)
		if err != nil {
			return cacheKeyResponse{}, err
		}
		fp = parsed
		if fpHash == "" {
			h, err := fingerprint.Hash(fp)
			if err != nil {
				return cacheKeyResponse{}, err
			}
			fpHash = h
		}
	}
	if fpHash == "" {
		return cacheKeyResponse{}, fmt.Errorf("request needs fingerprint_hash or fingerprint")
	}
	inputs := req.Inputs
	if req.Collect != nil {
		dir := req.Collect.Dir
		if dir == "" {
			dir = "."
		}
		collectFP := fp
		if collectFP == nil {
			captured, err := fingerprint.Capture(dir)
			if err != nil {
				return cacheKeyResponse{}, fmt.Errorf("fingerprint capture failed: %w", err)
			}
			collectFP = captured
		}
		cdir := filepath.Join(dir, ".localci", "cache")
		res, err := hermetic.CollectInputsDetailed(dir, collectFP, req.Collect.Workflow,
			req.Collect.Globs, []string{cdir}, nil)
		if err != nil {
			return cacheKeyResponse{}, err
		}
		inputs = res.Inputs
	}
	envHashes := hermetic.EnvKeyHashes(req.EnvAssignments)
	if envHashes == nil {
		envHashes = []string{}
	}
	services := hermetic.SortedServiceImages(req.Services)
	kc := hermetic.KeyContext{WorkDir: req.WorkDir, Shell: req.Shell, ServiceDetail: req.ServiceDetail}
	material, err := hermetic.KeyMaterialJSONWithContext(fpHash, req.Job, req.Command, req.Script,
		req.Image, inputs, envHashes, services, kc)
	if err != nil {
		return cacheKeyResponse{}, err
	}
	key, err := hermetic.CacheKeyWithContext(fpHash, req.Job, req.Command, req.Script,
		req.Image, inputs, envHashes, services, kc)
	if err != nil {
		return cacheKeyResponse{}, err
	}
	return cacheKeyResponse{
		SchemaVersion:   contractSchemaVersion,
		CacheKey:        key,
		FingerprintHash: fpHash,
		EnvHashes:       envHashes,
		EnvHash:         hermetic.EnvHash(req.EnvAssignments),
		KeyMaterialJSON: material,
	}, nil
}
