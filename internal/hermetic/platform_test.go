package hermetic

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Ciago-Technologies/local-ci/internal/container"
	"github.com/Ciago-Technologies/local-ci/internal/fingerprint"
)

const (
	goldenDigestImage   = "golang:1.23@sha256:ba986a3cc02317d9fd8be478d0ca1b6ec98697a948c976436a85376e50e12a60"
	goldenDigestService = "db=postgres@sha256:59ab5ab3c94d2f5bf4f2895b2c7d1ee62ccb27127ac7f9da36862593d17ed34e"
	goldenFPHash        = "b53598982cda3d7702816426204d4721e7499b9f1f2e7a627af4971952207158"
)

func loadGoldenBundle(t *testing.T) *PlatformBundle {
	t.Helper()
	data, err := os.ReadFile("testdata/platform-bundle-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParsePlatformBundle(data)
	if err != nil {
		t.Fatalf("golden bundle must parse: %v", err)
	}
	return b
}

// mutateGolden decodes the golden bundle, applies fn to the
// job_result object, and re-encodes — for fail-closed probes.
func mutateGolden(t *testing.T, fn func(jr map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/platform-bundle-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatal(err)
	}
	jr, ok := top["job_result"].(map[string]any)
	if !ok {
		t.Fatal("golden has no job_result object")
	}
	fn(jr)
	out, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func goldenSteps(jr map[string]any) []any {
	steps, _ := jr["steps"].([]any)
	return steps
}

// TestPlatformGoldenTransform pins the §6 transform against
// the spec's golden bundle, field by field.
func TestPlatformGoldenTransform(t *testing.T) {
	b := loadGoldenBundle(t)
	records, steps, warnings, err := BundleToRecords(b, nil)
	if err != nil {
		t.Fatalf("transform: %v", err)
	}
	if len(records) != 2 || len(steps) != 2 {
		t.Fatalf("want 2 records, got %d (%v)", len(records), steps)
	}
	if steps[0] != "Test" || steps[1] != "Vet" {
		t.Fatalf("step order = %v", steps)
	}
	test := records[0]
	if test.Job != "test" {
		t.Errorf("job = %q", test.Job)
	}
	if strings.Join(test.Command, " ") != "go test ./..." || test.Script {
		t.Errorf("command = %v script=%v", test.Command, test.Script)
	}
	if test.Image != goldenDigestImage {
		t.Errorf("image = %q, want recorded digest verbatim", test.Image)
	}
	if len(test.Services) != 1 || test.Services[0] != goldenDigestService {
		t.Errorf("services = %v", test.Services)
	}
	if test.FingerprintHash != goldenFPHash {
		t.Errorf("fingerprint_hash = %q", test.FingerprintHash)
	}
	if h, err := fingerprint.Hash(test.Fingerprint); err != nil || h != goldenFPHash {
		t.Errorf("embedded fingerprint hashes to %q (err %v)", h, err)
	}
	if test.GitCommit != "9f2a1c4e5b6d7a8f9e0a1b2c3d4e5f6a7b8c9d0e" {
		t.Errorf("commit = %q", test.GitCommit)
	}
	if test.EnvHash != "93ce96615b18558c1366153c204899a419a076acd6a95fbafc02ad183ccc8dc9" {
		t.Errorf("env_hash = %q", test.EnvHash)
	}
	if test.DirtyHash != "347ec2ec3980d4218aa01511ec959f363cea235443b0e016ba3676fa413e1401" {
		t.Errorf("dirty_hash = %q", test.DirtyHash)
	}
	if test.Dirty || test.QuarantinedOnly {
		t.Errorf("dirty=%v quarantined_only=%v, want both false", test.Dirty, test.QuarantinedOnly)
	}
	if !test.Cached {
		t.Error("Test step had a cache hit — record must be cached=true")
	}
	if test.DurationMS != 250000 {
		t.Errorf("duration_ms = %d, want 250000", test.DurationMS)
	}
	if test.ExitCode != 0 {
		t.Errorf("exit_code = %d", test.ExitCode)
	}
	if len(test.EnvNames) != 2 || test.EnvNames[0] != "CI" || test.EnvNames[1] != "NODE_ENV" {
		t.Errorf("env_names = %v", test.EnvNames)
	}
	if len(test.Tests) != 4 {
		t.Fatalf("tests grouped on Test = %d, want 4", len(test.Tests))
	}
	if test.Tests[2].Name != "TestCacheKeyVectors" || !test.Tests[2].Cached {
		t.Errorf("cached per-test flag lost: %+v", test.Tests[2])
	}
	if len(test.Incomplete) != 0 {
		t.Errorf("incomplete = %v, want none", test.Incomplete)
	}
	vet := records[1]
	if !vet.Script || len(vet.Command) != 1 || vet.Command[0] != "go vet ./..." {
		t.Errorf("script form = %v script=%v", vet.Command, vet.Script)
	}
	if vet.Cached {
		t.Error("Vet had no cache entry — record must be cached=false")
	}
	if vet.DurationMS != 22000 {
		t.Errorf("vet duration_ms = %d", vet.DurationMS)
	}
	if len(vet.Tests) != 0 {
		t.Errorf("vet tests = %v", vet.Tests)
	}
	for _, w := range warnings {
		if strings.Contains(w, "digest-pinned") || strings.Contains(w, "disagrees") {
			t.Errorf("unexpected warning for golden: %s", w)
		}
	}
}

// TestPlatformGoldenReplayAcceptance is the Phase 1 acceptance
// test: golden bundle → transform → select → replay dry-run
// must reproduce the recorded digest image, digest service,
// command, TZ/locale, and the recorded-image warning. This is
// the Phase 0 manual round-trip, promoted to a permanent test.
func TestPlatformGoldenReplayAcceptance(t *testing.T) {
	b := loadGoldenBundle(t)
	records, steps, _, err := BundleToRecords(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	idx, note, err := SelectPlatformStep(b, records, steps, "")
	if err != nil {
		t.Fatal(err)
	}
	if steps[idx] != "Test" {
		t.Fatalf("successful job must default to first executed step, got %q (%s)", steps[idx], note)
	}
	rec := records[idx]
	img, warnings := ReplayImageForRecord(&rec, rec.Fingerprint, rec.Command, rec.Script)
	if img != goldenDigestImage {
		t.Fatalf("replay image = %q, want recorded digest %q", img, goldenDigestImage)
	}
	foundRecordedWarning := false
	for _, w := range warnings {
		if strings.Contains(w, "recorded image") && strings.Contains(w, "using the recorded image") {
			foundRecordedWarning = true
		}
	}
	if !foundRecordedWarning {
		t.Errorf("recorded-image warning missing: %v", warnings)
	}
	env, _ := ReplayEnvWithWarnings(rec.Fingerprint)
	if !contains(env, "TZ=Asia/Kolkata") || !contains(env, "LANG=en_US.UTF-8") {
		t.Errorf("replay env = %v", env)
	}
	opts := container.Options{
		Image:    img,
		Dir:      ".",
		Env:      env,
		Services: ReplayServicesForRecord(&rec, rec.Fingerprint),
		Command:  rec.Command,
		Script:   rec.Script,
		DryRun:   true,
	}
	var stdout, stderr bytes.Buffer
	code, err := container.Run(opts, &stdout, &stderr)
	if err != nil || code != 0 {
		t.Fatalf("dry-run: code=%d err=%v", code, err)
	}
	out := stdout.String()
	for _, want := range []string{goldenDigestImage, "# service db:", "postgres@sha256:59ab5ab3c94d2f5bf4f2895b2c7d1ee62ccb27127ac7f9da36862593d17ed34e", "go test ./..."} {
		if !strings.Contains(out, want) {
			t.Errorf("dry-run output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "golang:1.23 ") || strings.Contains(out, "golang:1.23\n") {
		t.Errorf("dry-run derived a tag image instead of the recorded digest:\n%s", out)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// TestPlatformFailClosedEcho: executed steps without exactly
// one echo are rejected with no partial records (D2 guard).
func TestPlatformFailClosedEcho(t *testing.T) {
	// Echo removed from an executed step.
	data := mutateGolden(t, func(jr map[string]any) {
		delete(goldenSteps(jr)[0].(map[string]any), "command")
	})
	b, err := ParsePlatformBundle(data)
	if err != nil {
		t.Fatalf("parse should succeed (echo is a transform rule): %v", err)
	}
	records, _, _, err := BundleToRecords(b, nil)
	if err == nil {
		t.Fatal("missing echo must fail closed")
	}
	if records != nil {
		t.Fatalf("fail-closed must return no partial records, got %d", len(records))
	}
	if !strings.Contains(err.Error(), "echo") {
		t.Errorf("error should name the echo problem: %v", err)
	}

	// Both echoes present.
	data = mutateGolden(t, func(jr map[string]any) {
		goldenSteps(jr)[0].(map[string]any)["script"] = "go test ./..."
	})
	b, err = ParsePlatformBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BundleToRecords(b, nil); err == nil {
		t.Fatal("both echoes must fail closed")
	}

	// Empty command array is not an echo.
	data = mutateGolden(t, func(jr map[string]any) {
		goldenSteps(jr)[0].(map[string]any)["command"] = []any{}
	})
	b, err = ParsePlatformBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BundleToRecords(b, nil); err == nil {
		t.Fatal("empty command echo must fail closed")
	}
}

// TestPlatformJobSpecFallback: a v0.2-style bundle (no
// job_name, no echoes) replays via --jobspec; without it, it
// fails closed.
func TestPlatformJobSpecFallback(t *testing.T) {
	data := mutateGolden(t, func(jr map[string]any) {
		delete(jr, "job_name")
		delete(goldenSteps(jr)[0].(map[string]any), "command")
		delete(goldenSteps(jr)[1].(map[string]any), "script")
	})
	b, err := ParsePlatformBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BundleToRecords(b, nil); err == nil {
		t.Fatal("v0.2 bundle without jobspec must fail closed")
	}
	jsData, err := os.ReadFile("testdata/platform-jobspec-golden.json")
	if err != nil {
		t.Fatal(err)
	}
	js, err := ParsePlatformJobSpec(jsData)
	if err != nil {
		t.Fatal(err)
	}
	records, steps, _, err := BundleToRecords(b, js)
	if err != nil {
		t.Fatalf("jobspec fallback: %v", err)
	}
	if len(records) != 2 || steps[0] != "Test" || steps[1] != "Vet" {
		t.Fatalf("records = %v", steps)
	}
	if records[0].Job != "test" || strings.Join(records[0].Command, " ") != "go test ./..." {
		t.Errorf("fallback record = job %q command %v", records[0].Job, records[0].Command)
	}
	if !records[1].Script || records[1].Command[0] != "go vet ./..." {
		t.Errorf("fallback script record = %v", records[1].Command)
	}
}

// TestPlatformValidation: schema-semantics rejections and
// tolerances.
func TestPlatformValidation(t *testing.T) {
	// Missing required field.
	data := mutateGolden(t, func(jr map[string]any) { delete(jr, "commit") })
	if _, err := ParsePlatformBundle(data); err == nil {
		t.Error("missing commit must be rejected")
	}
	// Bad status.
	data = mutateGolden(t, func(jr map[string]any) { jr["status"] = "exploded" })
	if _, err := ParsePlatformBundle(data); err == nil {
		t.Error("unknown status must be rejected")
	}
	// Fingerprint hash mismatch (integrity).
	data = mutateGolden(t, func(jr map[string]any) {
		jr["fingerprint_hash"] = strings.Repeat("0", 64)
	})
	if _, err := ParsePlatformBundle(data); err == nil {
		t.Error("fingerprint_hash mismatch must be rejected")
	}
	// Unknown extra fields tolerated.
	data = mutateGolden(t, func(jr map[string]any) {
		jr["future_field"] = map[string]any{"x": 1}
		goldenSteps(jr)[0].(map[string]any)["future_step_field"] = true
	})
	b, err := ParsePlatformBundle(data)
	if err != nil {
		t.Fatalf("unknown fields must be ignored: %v", err)
	}
	if _, _, _, err := BundleToRecords(b, nil); err != nil {
		t.Fatalf("unknown fields must not break the transform: %v", err)
	}
	// Invalid image ref.
	data = mutateGolden(t, func(jr map[string]any) { jr["image_actual"] = "golang@md5:abc" })
	if _, err := ParsePlatformBundle(data); err == nil {
		t.Error("invalid image_actual must be rejected")
	}
	// Orphan test_result fails closed.
	data = mutateGolden(t, func(jr map[string]any) {
		trs := jr["test_results"].([]any)
		trs[0].(map[string]any)["step"] = "Nope"
	})
	b, err = ParsePlatformBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := BundleToRecords(b, nil); err == nil {
		t.Error("orphan test_result must fail closed")
	}
}

// TestPlatformStepSelection: failed-step default, explicit
// step, null-exit handling.
func TestPlatformStepSelection(t *testing.T) {
	data := mutateGolden(t, func(jr map[string]any) {
		jr["status"] = "failed"
		vet := goldenSteps(jr)[1].(map[string]any)
		vet["status"] = "failed"
		vet["exit_code"] = 1
		// Add a never-started step.
		jr["steps"] = append(goldenSteps(jr), map[string]any{
			"name": "Deploy", "status": "skipped", "exit_code": nil,
		})
	})
	b, err := ParsePlatformBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	records, steps, _, err := BundleToRecords(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("null-exit step must produce no record, got %d records", len(records))
	}
	idx, _, err := SelectPlatformStep(b, records, steps, "")
	if err != nil {
		t.Fatal(err)
	}
	if steps[idx] != "Vet" {
		t.Fatalf("default must pick the failed step, got %q", steps[idx])
	}
	idx, _, err = SelectPlatformStep(b, records, steps, "Test")
	if err != nil || steps[idx] != "Test" {
		t.Fatalf("explicit step: idx=%d err=%v", idx, err)
	}
	if _, _, err := SelectPlatformStep(b, records, steps, "Deploy"); err == nil {
		t.Error("selecting a never-started step must error")
	}
	if _, _, err := SelectPlatformStep(b, records, steps, "Nope"); err == nil {
		t.Error("selecting an unknown step must error")
	}
}
