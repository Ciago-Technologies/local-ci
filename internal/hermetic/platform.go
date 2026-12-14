package hermetic

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

// Platform replay bundles (JobResult v1.2, platform spec v0.3).
//
// A replay bundle is {bundle_version: "1.0", job_result,
// fingerprint} as produced by the LocalCI platform (Repo B).
// BundleToRecords transforms it into history RunRecords per the
// normative §6 transform in jobresult-v1.md, so the existing
// replay engine reproduces a platform job failure locally.
//
// The transform fails closed: a bundle whose executed steps do
// not carry exactly one command/script echo (the v1.2
// self-containment rule) is rejected with no partial records —
// replay never guesses the command it is about to run. The
// JobResult JSON Schema does not yet machine-enforce the echo
// (Repo A v0.3 verification, dispute D2), so this check is the
// enforcement until the schema catches up. A v0.2 bundle (no
// job_name, no echoes) can still be replayed when the matching
// JobSpec is supplied alongside (--jobspec); name and echoes
// then come from the JobSpec, never from invention.

// PlatformBundle is a parsed replay bundle.
type PlatformBundle struct {
	BundleVersion string
	JobResult     *PlatformJobResult
	// Fingerprint is the bundle-level fingerprint duplicate;
	// nil when the bundle omits it. When present it must hash
	// identically to the JobResult fingerprint.
	Fingerprint *fingerprint.Fingerprint
}

// PlatformJobResult is the JobResult v1.2 envelope.
type PlatformJobResult struct {
	SpecVersion     string
	JobID           string
	JobName         string
	Attempt         int
	RunnerID        string
	Status          string
	StartedAt       time.Time
	FinishedAt      time.Time
	Commit          string
	EnvNames        []string
	EnvHash         string
	TreeHash        string
	Services        []PlatformService
	Fingerprint     *fingerprint.Fingerprint
	FingerprintHash string
	ImageActual     string
	Steps           []PlatformStep
	CacheEntries    []PlatformCacheEntry
	TestResults     []PlatformTestResult
	HasTestResults  bool
	TestsTotal      *int
	TestsPassed     *int
	TestsFailed     *int
	TestsSkipped    *int
}

// PlatformService is one actually-started service.
type PlatformService struct {
	Name        string
	ImageActual string
}

// PlatformStep is one executed (or skipped) job step.
type PlatformStep struct {
	Name            string
	Status          string
	ExitCode        *int // nil: never started / killed before an exit code existed
	DurationSeconds float64
	HasDuration     bool
	Command         []string
	Script          string
	HasCommand      bool
	HasScript       bool
}

// PlatformCacheEntry is one step's cache outcome.
type PlatformCacheEntry struct {
	Step    string
	Outcome string
}

// PlatformTestResult is one per-test result from the bundle.
type PlatformTestResult struct {
	Name             string
	Package          string
	Status           string
	DurationMS       int64
	Cached           bool
	Flaky            bool
	Step             string
	IncompleteReason string
}

// PlatformJobSpec is the minimal JobSpec shape the --jobspec
// fallback reads: the job name and each step's command echo.
type PlatformJobSpec struct {
	Name  string
	JobID string
	Steps []PlatformJobSpecStep
}

// PlatformJobSpecStep is one JobSpec step's echo-relevant part.
type PlatformJobSpecStep struct {
	Name       string
	Command    []string
	Script     string
	HasCommand bool
	HasScript  bool
	HasUses    bool
}

var platformJobStatuses = map[string]bool{
	"success": true, "failed": true, "cancelled": true,
	"timed_out": true, "runner_lost": true,
}

var platformStepStatuses = map[string]bool{
	"success": true, "failed": true, "skipped": true,
	"cancelled": true, "timed_out": true,
}

var hexHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParsePlatformBundle decodes and validates a replay bundle
// (or a bare JobResult) against JobResult v1.2 schema
// semantics: required fields, enums, timestamp formats, image
// grammar, and the fingerprint_hash integrity check. Unknown
// fields are ignored (contract hygiene). job_name and step
// echoes are NOT required here — BundleToRecords enforces them
// (a supplied JobSpec can provide both for v0.2 bundles).
func ParsePlatformBundle(data []byte) (*PlatformBundle, error) {
	top, err := decodeObject(data, "bundle")
	if err != nil {
		return nil, err
	}
	bundle := &PlatformBundle{}
	jrRaw := data
	if raw, ok := top["job_result"]; ok {
		if v, present := top["bundle_version"]; present {
			var bv string
			if err := json.Unmarshal(v, &bv); err != nil || bv != "1.0" {
				return nil, fmt.Errorf("bundle: unsupported bundle_version (want \"1.0\")")
			}
			bundle.BundleVersion = bv
		}
		jrRaw = raw
		if fpRaw, present := top["fingerprint"]; present {
			fp, err := fingerprint.ParseFingerprint(fpRaw, "bundle fingerprint")
			if err != nil {
				return nil, err
			}
			bundle.Fingerprint = fp
		}
	}
	jr, err := parsePlatformJobResult(jrRaw)
	if err != nil {
		return nil, err
	}
	bundle.JobResult = jr
	if bundle.Fingerprint != nil {
		h, err := fingerprint.Hash(bundle.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("bundle: hashing bundle fingerprint: %w", err)
		}
		if h != jr.FingerprintHash {
			return nil, fmt.Errorf("bundle: bundle-level fingerprint hash %s does not match job_result fingerprint_hash %s — inconsistent bundle", h, jr.FingerprintHash)
		}
	}
	return bundle, nil
}

// ParsePlatformJobSpec decodes the minimal JobSpec shape used
// by the --jobspec fallback.
func ParsePlatformJobSpec(data []byte) (*PlatformJobSpec, error) {
	top, err := decodeObject(data, "jobspec")
	if err != nil {
		return nil, err
	}
	js := &PlatformJobSpec{}
	if v, ok := top["name"]; ok {
		_ = json.Unmarshal(v, &js.Name)
	}
	if v, ok := top["job_id"]; ok {
		_ = json.Unmarshal(v, &js.JobID)
	}
	rawSteps, ok := top["steps"]
	if !ok {
		return nil, fmt.Errorf("jobspec: missing required field \"steps\"")
	}
	var steps []json.RawMessage
	if err := json.Unmarshal(rawSteps, &steps); err != nil {
		return nil, fmt.Errorf("jobspec: steps: %w", err)
	}
	for i, raw := range steps {
		m, err := decodeObject(raw, fmt.Sprintf("jobspec step %d", i))
		if err != nil {
			return nil, err
		}
		var st PlatformJobSpecStep
		if v, ok := m["name"]; ok {
			_ = json.Unmarshal(v, &st.Name)
		}
		if st.Name == "" {
			return nil, fmt.Errorf("jobspec: step %d has no name", i)
		}
		if v, ok := m["command"]; ok {
			st.HasCommand = true
			if err := json.Unmarshal(v, &st.Command); err != nil {
				return nil, fmt.Errorf("jobspec: step %q command: %w", st.Name, err)
			}
		}
		if v, ok := m["script"]; ok {
			st.HasScript = true
			if err := json.Unmarshal(v, &st.Script); err != nil {
				return nil, fmt.Errorf("jobspec: step %q script: %w", st.Name, err)
			}
		}
		if _, ok := m["uses"]; ok {
			st.HasUses = true
		}
		js.Steps = append(js.Steps, st)
	}
	return js, nil
}

func parsePlatformJobResult(data []byte) (*PlatformJobResult, error) {
	m, err := decodeObject(data, "job_result")
	if err != nil {
		return nil, err
	}
	jr := &PlatformJobResult{}
	reqString := func(key string, dst *string, allowEmpty bool) error {
		raw, ok := m[key]
		if !ok {
			return fmt.Errorf("job_result: missing required field %q", key)
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("job_result: field %q: %w", key, err)
		}
		if !allowEmpty && strings.TrimSpace(*dst) == "" {
			return fmt.Errorf("job_result: field %q must not be empty", key)
		}
		return nil
	}
	if err := reqString("spec_version", &jr.SpecVersion, false); err != nil {
		return nil, err
	}
	if jr.SpecVersion != "1.0" {
		return nil, fmt.Errorf("job_result: unsupported spec_version %q (want \"1.0\")", jr.SpecVersion)
	}
	if err := reqString("job_id", &jr.JobID, false); err != nil {
		return nil, err
	}
	if raw, ok := m["job_name"]; ok {
		if err := json.Unmarshal(raw, &jr.JobName); err != nil {
			return nil, fmt.Errorf("job_result: field \"job_name\": %w", err)
		}
	}
	if raw, ok := m["attempt"]; ok {
		if err := json.Unmarshal(raw, &jr.Attempt); err != nil || jr.Attempt < 1 {
			return nil, fmt.Errorf("job_result: field \"attempt\" must be a positive integer")
		}
	} else {
		return nil, fmt.Errorf("job_result: missing required field \"attempt\"")
	}
	if err := reqString("runner_id", &jr.RunnerID, false); err != nil {
		return nil, err
	}
	if err := reqString("status", &jr.Status, false); err != nil {
		return nil, err
	}
	if !platformJobStatuses[jr.Status] {
		return nil, fmt.Errorf("job_result: unknown status %q", jr.Status)
	}
	for key, dst := range map[string]*time.Time{"started_at": &jr.StartedAt, "finished_at": &jr.FinishedAt} {
		raw, ok := m[key]
		if !ok {
			return nil, fmt.Errorf("job_result: missing required field %q", key)
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("job_result: field %q: %w", key, err)
		}
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil, fmt.Errorf("job_result: field %q is not an RFC 3339 timestamp: %q", key, s)
		}
		*dst = t
	}
	if err := reqString("commit", &jr.Commit, false); err != nil {
		return nil, err
	}
	if raw, ok := m["env_names"]; ok {
		if err := json.Unmarshal(raw, &jr.EnvNames); err != nil {
			return nil, fmt.Errorf("job_result: field \"env_names\": %w", err)
		}
	} else {
		return nil, fmt.Errorf("job_result: missing required field \"env_names\"")
	}
	if err := reqString("env_hash", &jr.EnvHash, true); err != nil {
		return nil, err
	}
	if err := reqString("tree_hash", &jr.TreeHash, false); err != nil {
		return nil, err
	}
	if raw, ok := m["services"]; ok {
		var svcs []struct {
			Name        string `json:"name"`
			ImageActual string `json:"image_actual"`
		}
		if err := json.Unmarshal(raw, &svcs); err != nil {
			return nil, fmt.Errorf("job_result: field \"services\": %w", err)
		}
		for _, s := range svcs {
			if s.Name == "" || s.ImageActual == "" {
				return nil, fmt.Errorf("job_result: service entries need name and image_actual")
			}
			if err := container.ValidateImageRef(s.ImageActual); err != nil {
				return nil, fmt.Errorf("job_result: service %q image_actual: %w", s.Name, err)
			}
			jr.Services = append(jr.Services, PlatformService{Name: s.Name, ImageActual: s.ImageActual})
		}
	} else {
		return nil, fmt.Errorf("job_result: missing required field \"services\"")
	}
	fpRaw, ok := m["fingerprint"]
	if !ok {
		return nil, fmt.Errorf("job_result: missing required field \"fingerprint\"")
	}
	fp, err := fingerprint.ParseFingerprint(fpRaw, "job_result fingerprint")
	if err != nil {
		return nil, err
	}
	jr.Fingerprint = fp
	if err := reqString("fingerprint_hash", &jr.FingerprintHash, false); err != nil {
		return nil, err
	}
	if !hexHashRe.MatchString(jr.FingerprintHash) {
		return nil, fmt.Errorf("job_result: fingerprint_hash is not a lowercase sha256 hex digest")
	}
	computed, err := fingerprint.Hash(fp)
	if err != nil {
		return nil, fmt.Errorf("job_result: hashing fingerprint: %w", err)
	}
	if computed != jr.FingerprintHash {
		return nil, fmt.Errorf("job_result: fingerprint_hash %s does not match the embedded fingerprint (computed %s) — corrupt or mismatched bundle", jr.FingerprintHash, computed)
	}
	if err := reqString("image_actual", &jr.ImageActual, false); err != nil {
		return nil, err
	}
	if err := container.ValidateImageRef(jr.ImageActual); err != nil {
		return nil, fmt.Errorf("job_result: image_actual: %w", err)
	}
	stepsRaw, ok := m["steps"]
	if !ok {
		return nil, fmt.Errorf("job_result: missing required field \"steps\"")
	}
	steps, err := parsePlatformSteps(stepsRaw)
	if err != nil {
		return nil, err
	}
	jr.Steps = steps
	if raw, ok := m["cache_entries"]; ok {
		var entries []struct {
			Step    string `json:"step"`
			Outcome string `json:"outcome"`
		}
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, fmt.Errorf("job_result: field \"cache_entries\": %w", err)
		}
		for _, e := range entries {
			if e.Step == "" || (e.Outcome != "hit" && e.Outcome != "miss" && e.Outcome != "skipped") {
				return nil, fmt.Errorf("job_result: cache_entries need step and outcome hit|miss|skipped")
			}
			jr.CacheEntries = append(jr.CacheEntries, PlatformCacheEntry{Step: e.Step, Outcome: e.Outcome})
		}
	}
	if raw, ok := m["test_results"]; ok {
		jr.HasTestResults = true
		var trs []json.RawMessage
		if err := json.Unmarshal(raw, &trs); err != nil {
			return nil, fmt.Errorf("job_result: field \"test_results\": %w", err)
		}
		for i, rawTR := range trs {
			tr, err := parsePlatformTestResult(rawTR, i)
			if err != nil {
				return nil, err
			}
			jr.TestResults = append(jr.TestResults, tr)
		}
	}
	if raw, ok := m["tests"]; ok {
		var counts struct {
			Total   *int `json:"total"`
			Passed  *int `json:"passed"`
			Failed  *int `json:"failed"`
			Skipped *int `json:"skipped"`
		}
		if err := json.Unmarshal(raw, &counts); err == nil {
			jr.TestsTotal, jr.TestsPassed, jr.TestsFailed, jr.TestsSkipped =
				counts.Total, counts.Passed, counts.Failed, counts.Skipped
		}
	}
	return jr, nil
}

func parsePlatformSteps(raw json.RawMessage) ([]PlatformStep, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("job_result: field \"steps\": %w", err)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("job_result: steps must not be empty")
	}
	steps := make([]PlatformStep, 0, len(items))
	seen := map[string]bool{}
	for i, item := range items {
		m, err := decodeObject(item, fmt.Sprintf("job_result step %d", i))
		if err != nil {
			return nil, err
		}
		var st PlatformStep
		nameRaw, ok := m["name"]
		if !ok {
			return nil, fmt.Errorf("job_result: step %d missing required field \"name\"", i)
		}
		if err := json.Unmarshal(nameRaw, &st.Name); err != nil || st.Name == "" {
			return nil, fmt.Errorf("job_result: step %d name must be a non-empty string", i)
		}
		if seen[st.Name] {
			return nil, fmt.Errorf("job_result: duplicate step name %q", st.Name)
		}
		seen[st.Name] = true
		statusRaw, ok := m["status"]
		if !ok {
			return nil, fmt.Errorf("job_result: step %q missing required field \"status\"", st.Name)
		}
		if err := json.Unmarshal(statusRaw, &st.Status); err != nil || !platformStepStatuses[st.Status] {
			return nil, fmt.Errorf("job_result: step %q has unknown status", st.Name)
		}
		ecRaw, ok := m["exit_code"]
		if !ok {
			return nil, fmt.Errorf("job_result: step %q missing required field \"exit_code\" (use null when the step never started)", st.Name)
		}
		if string(ecRaw) != "null" {
			var ec int
			if err := json.Unmarshal(ecRaw, &ec); err != nil {
				return nil, fmt.Errorf("job_result: step %q exit_code must be an integer or null", st.Name)
			}
			st.ExitCode = &ec
		}
		if v, ok := m["duration_seconds"]; ok {
			st.HasDuration = true
			if err := json.Unmarshal(v, &st.DurationSeconds); err != nil || st.DurationSeconds < 0 {
				return nil, fmt.Errorf("job_result: step %q duration_seconds must be a non-negative number", st.Name)
			}
		}
		if v, ok := m["command"]; ok {
			st.HasCommand = true
			if err := json.Unmarshal(v, &st.Command); err != nil {
				return nil, fmt.Errorf("job_result: step %q command: %w", st.Name, err)
			}
		}
		if v, ok := m["script"]; ok {
			st.HasScript = true
			if err := json.Unmarshal(v, &st.Script); err != nil {
				return nil, fmt.Errorf("job_result: step %q script: %w", st.Name, err)
			}
		}
		steps = append(steps, st)
	}
	return steps, nil
}

func parsePlatformTestResult(raw json.RawMessage, i int) (PlatformTestResult, error) {
	m, err := decodeObject(raw, fmt.Sprintf("job_result test_result %d", i))
	if err != nil {
		return PlatformTestResult{}, err
	}
	var tr PlatformTestResult
	get := func(key string, dst *string) error {
		v, ok := m[key]
		if !ok {
			return fmt.Errorf("job_result: test_result %d missing required field %q", i, key)
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return fmt.Errorf("job_result: test_result %d field %q: %w", i, key, err)
		}
		return nil
	}
	if err := get("name", &tr.Name); err != nil {
		return tr, err
	}
	if err := get("status", &tr.Status); err != nil {
		return tr, err
	}
	switch tr.Status {
	case StatusPass, StatusFail, StatusSkip, StatusIncomplete:
	default:
		return tr, fmt.Errorf("job_result: test_result %d (%q) has unknown status %q", i, tr.Name, tr.Status)
	}
	if err := get("step", &tr.Step); err != nil {
		return tr, err
	}
	if v, ok := m["duration_ms"]; ok {
		if err := json.Unmarshal(v, &tr.DurationMS); err != nil || tr.DurationMS < 0 {
			return tr, fmt.Errorf("job_result: test_result %d (%q) duration_ms must be a non-negative integer", i, tr.Name)
		}
	} else {
		return tr, fmt.Errorf("job_result: test_result %d missing required field \"duration_ms\"", i)
	}
	if v, ok := m["package"]; ok {
		_ = json.Unmarshal(v, &tr.Package)
	}
	if v, ok := m["cached"]; ok {
		_ = json.Unmarshal(v, &tr.Cached)
	}
	if v, ok := m["flaky"]; ok {
		_ = json.Unmarshal(v, &tr.Flaky)
	}
	if v, ok := m["incomplete_reason"]; ok {
		_ = json.Unmarshal(v, &tr.IncompleteReason)
	}
	return tr, nil
}

func decodeObject(data []byte, what string) (map[string]json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil, fmt.Errorf("%s: empty or null JSON", what)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if m == nil {
		return nil, fmt.Errorf("%s: expected a JSON object", what)
	}
	return m, nil
}

// BundleToRecords transforms a validated bundle into history
// records per JobResult v1.2 §6: one record per executed step
// (exit_code null → no record), in step order. It returns the
// records, their step names (parallel slice), warnings, and an
// error. On error no records are returned — the transform
// never produces a partial history from a bundle it cannot
// fully honour.
//
// Fail-closed rules: an executed step must carry exactly one
// of command/script echo (from the bundle, or from the
// matching JobSpec step when a JobSpec is supplied); both or
// neither is an error. The job name likewise comes from the
// bundle or the JobSpec, never invented.
func BundleToRecords(bundle *PlatformBundle, jobSpec *PlatformJobSpec) ([]RunRecord, []string, []string, error) {
	if bundle == nil || bundle.JobResult == nil {
		return nil, nil, nil, fmt.Errorf("bundle: no job_result")
	}
	jr := bundle.JobResult
	var warnings []string

	jobName := jr.JobName
	if jobSpec != nil && jobSpec.Name != "" {
		if jobName == "" {
			jobName = jobSpec.Name
		} else if jobSpec.Name != jobName {
			warnings = append(warnings, fmt.Sprintf("jobspec name %q differs from bundle job_name %q — using the bundle's", jobSpec.Name, jobName))
		}
	}
	if jobName == "" {
		return nil, nil, nil, fmt.Errorf("bundle: job_result has no job_name (pre-v1.2 bundle) — supply the matching JobSpec with --jobspec")
	}

	// Services: sorted "name=image_actual" (Repo A record form).
	svcSeen := map[string]string{}
	var services []string
	for _, s := range jr.Services {
		if prev, dup := svcSeen[s.Name]; dup {
			if prev == s.ImageActual {
				warnings = append(warnings, fmt.Sprintf("service %q listed twice with the same image — deduplicated", s.Name))
				continue
			}
			return nil, nil, nil, fmt.Errorf("bundle: service %q listed with two different images (%s, %s)", s.Name, prev, s.ImageActual)
		}
		svcSeen[s.Name] = s.ImageActual
		services = append(services, s.Name+"="+s.ImageActual)
	}
	sort.Strings(services)

	if !strings.Contains(jr.ImageActual, "@sha256:") && !strings.Contains(jr.ImageActual, "@sha512:") {
		warnings = append(warnings, fmt.Sprintf("image_actual %s is not digest-pinned — replay may pull a different image than the one that ran", jr.ImageActual))
	}
	if jr.Fingerprint != nil && jr.Fingerprint.GitCommit != "" && jr.Fingerprint.GitCommit != jr.Commit {
		warnings = append(warnings, fmt.Sprintf("job_result commit %s differs from fingerprint git_commit %s — using the job_result commit", jr.Commit, jr.Fingerprint.GitCommit))
	}

	cacheHit := map[string]bool{}
	for _, e := range jr.CacheEntries {
		if e.Outcome == "hit" {
			cacheHit[e.Step] = true
		}
	}

	// Group per-test results by step; orphans fail closed.
	stepNames := map[string]bool{}
	for _, st := range jr.Steps {
		stepNames[st.Name] = true
	}
	testsByStep := map[string][]TestResult{}
	for _, tr := range jr.TestResults {
		if !stepNames[tr.Step] {
			return nil, nil, nil, fmt.Errorf("bundle: test_result %q references unknown step %q", tr.Name, tr.Step)
		}
		testsByStep[tr.Step] = append(testsByStep[tr.Step], TestResult{
			Name:             tr.Name,
			Package:          tr.Package,
			Status:           tr.Status,
			DurationMS:       tr.DurationMS,
			Cached:           tr.Cached,
			Flaky:            tr.Flaky,
			Incomplete:       tr.Status == StatusIncomplete,
			IncompleteReason: tr.IncompleteReason,
		})
	}
	if jr.HasTestResults && jr.TestsTotal != nil {
		var passed, failed, skipped int
		for _, tr := range jr.TestResults {
			switch tr.Status {
			case StatusPass:
				passed++
			case StatusFail:
				failed++
			case StatusSkip:
				skipped++
			}
		}
		if *jr.TestsTotal != len(jr.TestResults) ||
			(jr.TestsPassed != nil && *jr.TestsPassed != passed) ||
			(jr.TestsFailed != nil && *jr.TestsFailed != failed) ||
			(jr.TestsSkipped != nil && *jr.TestsSkipped != skipped) {
			warnings = append(warnings, "tests counts summary disagrees with test_results — using the per-test results")
		}
	}

	var records []RunRecord
	var recordSteps []string
	for _, st := range jr.Steps {
		command, script, err := resolveStepEcho(st, jobSpec)
		if err != nil {
			return nil, nil, nil, err
		}
		if st.ExitCode == nil {
			if len(testsByStep[st.Name]) > 0 {
				warnings = append(warnings, fmt.Sprintf("step %q did not execute but carries test results — dropped", st.Name))
			}
			continue
		}
		if command == nil && !script {
			// resolveStepEcho already errors for executed steps;
			// this guards the invariant if it ever changes.
			return nil, nil, nil, fmt.Errorf("bundle: step %q has no command echo", st.Name)
		}
		if !st.HasDuration {
			warnings = append(warnings, fmt.Sprintf("step %q has no duration_seconds — recorded as 0", st.Name))
		}
		tests := testsByStep[st.Name]
		rec := RunRecord{
			Timestamp:       jr.StartedAt,
			Job:             jobName,
			Command:         command,
			Script:          script,
			Image:           jr.ImageActual,
			FingerprintHash: jr.FingerprintHash,
			Fingerprint:     jr.Fingerprint,
			GitCommit:       jr.Commit,
			ExitCode:        *st.ExitCode,
			DurationMS:      int64(math.Round(st.DurationSeconds * 1000)),
			Tests:           tests,
			EnvHash:         jr.EnvHash,
			EnvNames:        append([]string{}, jr.EnvNames...),
			Services:        append([]string{}, services...),
			Dirty:           false,
			DirtyHash:       jr.TreeHash,
			Incomplete:      EvidenceFromTests(tests).Incomplete,
			Cached:          cacheHit[st.Name],
			QuarantinedOnly: false,
		}
		records = append(records, rec)
		recordSteps = append(recordSteps, st.Name)
	}
	return records, recordSteps, warnings, nil
}

// resolveStepEcho returns the replay command for a step: argv
// form (script=false) or script form (command=[scriptText],
// script=true, mirroring Repo A's own record form). Executed
// steps must resolve to exactly one echo — from the bundle, or
// from the matching JobSpec step when the bundle carries none.
// Both echoes present is malformed and always an error.
func resolveStepEcho(st PlatformStep, jobSpec *PlatformJobSpec) ([]string, bool, error) {
	hasCmd := st.HasCommand && len(st.Command) > 0
	hasScript := st.HasScript && strings.TrimSpace(st.Script) != ""
	if st.HasCommand && st.HasScript {
		return nil, false, fmt.Errorf("bundle: step %q echoes both command and script — exactly one is required", st.Name)
	}
	if hasCmd {
		return append([]string{}, st.Command...), false, nil
	}
	if hasScript {
		return []string{st.Script}, true, nil
	}
	// No usable echo in the bundle.
	if st.ExitCode == nil {
		return nil, false, nil // never executed: no record, no echo needed
	}
	if jobSpec != nil {
		for _, js := range jobSpec.Steps {
			if js.Name != st.Name {
				continue
			}
			jsCmd := js.HasCommand && len(js.Command) > 0
			jsScript := js.HasScript && strings.TrimSpace(js.Script) != ""
			switch {
			case jsCmd && jsScript:
				return nil, false, fmt.Errorf("jobspec: step %q has both command and script — exactly one is required", st.Name)
			case jsCmd:
				return append([]string{}, js.Command...), false, nil
			case jsScript:
				return []string{js.Script}, true, nil
			case js.HasUses:
				return nil, false, fmt.Errorf("bundle: step %q is a uses: action step — it has no local command to replay", st.Name)
			default:
				return nil, false, fmt.Errorf("bundle: step %q has no command echo and the jobspec step has none either", st.Name)
			}
		}
		return nil, false, fmt.Errorf("bundle: step %q has no command echo and no jobspec step of that name exists", st.Name)
	}
	return nil, false, fmt.Errorf("bundle: step %q has no command/script echo — the bundle is not self-contained (supply --jobspec for pre-v1.2 bundles)", st.Name)
}

// SelectPlatformStep picks which transformed record replay
// reproduces: the explicitly named step, else the first failed
// step (status failed, falling back to first non-zero exit),
// else the first executed step (successful job). It returns
// the record index and a human-readable note.
func SelectPlatformStep(bundle *PlatformBundle, records []RunRecord, recordSteps []string, wantStep string) (int, string, error) {
	if len(records) == 0 {
		return 0, "", fmt.Errorf("bundle: no executed steps — nothing to replay")
	}
	if wantStep != "" {
		for i, name := range recordSteps {
			if name == wantStep {
				return i, fmt.Sprintf("step %q selected explicitly", wantStep), nil
			}
		}
		for _, st := range bundle.JobResult.Steps {
			if st.Name == wantStep {
				return 0, "", fmt.Errorf("bundle: step %q did not execute (status %s) — nothing to replay for it", wantStep, st.Status)
			}
		}
		return 0, "", fmt.Errorf("bundle: no step named %q", wantStep)
	}
	// First failed step in step order (§6 replay targeting).
	for i, name := range recordSteps {
		for _, st := range bundle.JobResult.Steps {
			if st.Name == name && st.Status == "failed" {
				return i, fmt.Sprintf("replaying failed step %q", name), nil
			}
		}
	}
	for i, rec := range records {
		if rec.ExitCode != 0 {
			return i, fmt.Sprintf("replaying step %q (recorded exit %d)", recordSteps[i], rec.ExitCode), nil
		}
	}
	return 0, fmt.Sprintf("job recorded no failed step — replaying first executed step %q (use --step to choose another)", recordSteps[0]), nil
}
