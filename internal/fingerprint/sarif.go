package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// SARIF output for `localci diff --sarif`.
//
// One SARIF result per difference: rule id from the diff field
// (e.g. env:STRIPE_KEY -> env-STRIPE_KEY), level error for
// critical, warning for warning, note for info, message = the diff
// detail + fix. Human and --json outputs are untouched.
//
// env_value values are redacted in SARIF (they may be secrets
// the user opted into recording locally; SARIF is uploaded to
// code-scanning services): messages say the value differs and
// carry short hashes instead of the values.

type sarifReport struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri,omitempty"`
	Rules          []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name,omitempty"`
	ShortDescription     sarifMessage       `json:"shortDescription"`
	FullDescription      sarifMessage       `json:"fullDescription,omitempty"`
	DefaultConfiguration sarifConfiguration `json:"defaultConfiguration,omitempty"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           sarifRegion           `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// SarifLevel maps a LocalCI severity to a SARIF level.
func SarifLevel(severity string) string {
	switch severity {
	case SeverityCritical:
		return "error"
	case SeverityWarning:
		return "warning"
	default:
		return "note"
	}
}

// SarifRuleID sanitises a diff field into a SARIF rule id.
// "env:STRIPE_KEY" -> "env-STRIPE_KEY", "runtime:node" -> "runtime-node".
func SarifRuleID(field string) string {
	var b strings.Builder
	for _, r := range field {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	return b.String()
}

// sarifRuleIDs assigns a unique rule id per distinct field:
// fields that sanitise to the same id (e.g. "env:FOO-BAR" and
// "env:FOO/BAR") get a short hash of the full field appended,
// so their rules never collide.
func sarifRuleIDs(diffs []Difference) map[string]string {
	byBase := map[string]map[string]bool{}
	for _, d := range diffs {
		base := SarifRuleID(d.Field)
		if byBase[base] == nil {
			byBase[base] = map[string]bool{}
		}
		byBase[base][d.Field] = true
	}
	out := map[string]string{}
	for _, d := range diffs {
		base := SarifRuleID(d.Field)
		if len(byBase[base]) > 1 {
			sum := sha256.Sum256([]byte(d.Field))
			out[d.Field] = base + "-" + hex.EncodeToString(sum[:])[:8]
		} else {
			out[d.Field] = base
		}
	}
	return out
}

// sarifValue renders a diff side for SARIF, redacting
// env_value values to a short hash.
func sarifValue(d Difference, v string) string {
	if strings.HasPrefix(d.Field, "env_value:") {
		if v == "(missing)" || v == "" {
			return v
		}
		sum := sha256.Sum256([]byte(v))
		return "sha256:" + hex.EncodeToString(sum[:])[:8]
	}
	return v
}

// sarifFix returns the fix text for SARIF, with env_value
// values redacted (the human fix quotes the CI value).
func sarifFix(d Difference) string {
	if name, ok := strings.CutPrefix(d.Field, "env_value:"); ok {
		if d.A == "(missing)" || d.B == "(missing)" || strings.Contains(d.Detail, "not recorded") {
			return fmt.Sprintf("Re-capture the side that did not record %s with --include-values %s, then diff again.", name, name)
		}
		return fmt.Sprintf("Set %s to the same value on both sides — in the workflow job env for CI, and in your shell or .env locally.", name)
	}
	return d.Fix
}

// sarifLocationURI returns the artifact location for a diff:
// lockfile diffs point at the lockfile, everything else at
// the synthetic "localci-diff" location.
func sarifLocationURI(d Difference) string {
	if p, ok := strings.CutPrefix(d.Field, "lockfile:"); ok && p != "" {
		return p
	}
	return "localci-diff"
}

// ToSARIF converts diffs to a SARIF 2.1.0 report (JSON bytes).
func ToSARIF(diffs []Difference) ([]byte, error) {
	ruleIDs := sarifRuleIDs(diffs)
	rulesByID := map[string]sarifRule{}
	var rules []sarifRule
	results := []sarifResult{}

	for _, d := range diffs {
		ruleID := ruleIDs[d.Field]
		level := SarifLevel(d.Severity)
		if _, ok := rulesByID[ruleID]; !ok {
			rule := sarifRule{
				ID:                   ruleID,
				Name:                 ruleID,
				ShortDescription:     sarifMessage{Text: fmt.Sprintf("LocalCI difference: %s", d.Field)},
				FullDescription:      sarifMessage{Text: fmt.Sprintf("Local (%s) vs CI (%s)", sarifValue(d, d.A), sarifValue(d, d.B))},
				DefaultConfiguration: sarifConfiguration{Level: level},
			}
			rulesByID[ruleID] = rule
			rules = append(rules, rule)
		}
		var msg string
		if strings.HasPrefix(d.Field, "env_value:") {
			msg = fmt.Sprintf("%s: value differs (local %s, CI %s)", d.Field, sarifValue(d, d.A), sarifValue(d, d.B))
		} else {
			msg = d.Field + ": local = " + d.A + ", CI = " + d.B
		}
		if d.Detail != "" {
			msg += " (" + d.Detail + ")"
		}
		if fix := sarifFix(d); fix != "" {
			msg += ". Fix: " + fix
		}
		results = append(results, sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: sarifLocationURI(d)},
					Region:           sarifRegion{StartLine: 1},
				},
			}},
			PartialFingerprints: map[string]string{"localciField": d.Field},
		})
	}
	if results == nil {
		results = []sarifResult{}
	}
	report := sarifReport{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "LocalCI",
				InformationURI: "https://github.com/Ciago-Technologies/local-ci",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	return json.MarshalIndent(report, "", "  ")
}
