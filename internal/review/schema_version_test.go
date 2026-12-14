package review

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestSchemaVersionEmission pins the findings contract 1.0
// envelope: FormatJSON and SaveLastReview emit
// "schema_version": "1.0" additively, and the stored copy
// round-trips through LoadLastReview.
func TestSchemaVersionEmission(t *testing.T) {
	res := Result{
		Findings: []Finding{{
			ID: "0123456789ab", File: "main.go", Line: 3,
			Severity: "warning", Category: "ignored-error",
			Title: "ignored error", Evidence: "data, _ := os.ReadFile(p)",
			Source: "rule:ignored-error", State: StateConfirmed, Confidence: 1,
		}},
		Tier: "lite", FilesReviewed: 1,
	}
	out, err := FormatJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"schema_version": "1.0"`) {
		t.Errorf("FormatJSON missing schema_version:\n%s", out)
	}
	var env map[string]any
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatal(err)
	}
	if env["schema_version"] != FindingsSchemaVersion {
		t.Errorf("schema_version = %v, want %s", env["schema_version"], FindingsSchemaVersion)
	}
	for _, field := range []string{"findings", "suppressed_by_learnings", "discarded_bad_evidence", "rejected_by_verifier", "tier", "files_reviewed"} {
		if _, ok := env[field]; !ok {
			t.Errorf("envelope missing required field %q", field)
		}
	}

	dir := t.TempDir()
	if err := SaveLastReview(dir, res); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(LastReviewPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"schema_version": "1.0"`) {
		t.Errorf("last-review.json missing schema_version:\n%s", data)
	}
	loaded, err := LoadLastReview(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.SchemaVersion != FindingsSchemaVersion {
		t.Errorf("loaded schema_version = %q, want %s", loaded.SchemaVersion, FindingsSchemaVersion)
	}
	if len(loaded.Findings) != 1 {
		t.Errorf("loaded findings = %d, want 1", len(loaded.Findings))
	}
}
