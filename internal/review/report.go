package review

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// FormatTerminal renders the human report, grouped by file.
// Findings are secret-scrubbed at this render boundary: a
// hardcoded-secret finding must not republish the secret.
func FormatTerminal(res Result) string {
	res = scrubResult(res)
	var b strings.Builder
	// Change summary header (Phase 3).
	if len(res.ChangeSummary) > 0 {
		var symbols []string
		for _, fs := range res.ChangeSummary {
			symbols = append(symbols, fs.Symbols...)
		}
		b.WriteString(fmt.Sprintf("Change summary: %d file(s), +%d/-%d lines, risk tier %s",
			len(res.ChangeSummary), res.TotalAdded, res.TotalRemoved, res.Tier))
		if res.EffortMinutes > 0 {
			b.WriteString(fmt.Sprintf(", ~%d min review effort", res.EffortMinutes))
		}
		b.WriteString("\n")
		if len(symbols) > 0 {
			shown := symbols
			if len(shown) > 8 {
				shown = append(append([]string{}, shown[:8]...), fmt.Sprintf("+%d more", len(symbols)-8))
			}
			b.WriteString("Symbols changed: " + strings.Join(shown, ", ") + "\n")
		}
		for _, fs := range res.ChangeSummary {
			marker := ""
			if fs.Untracked {
				marker = " (untracked)"
			}
			b.WriteString(fmt.Sprintf("  %s%s (+%d/-%d): %s\n", fs.Path, marker, fs.Added, fs.Removed, fs.Summary))
		}
		if len(res.Attention) > 0 {
			b.WriteString("Files needing attention: " + strings.Join(res.Attention, ", ") + "\n")
		}
		b.WriteString("\n")
	}
	if len(res.Findings) == 0 {
		b.WriteString("LocalCI Review: no findings.\n")
	} else {
		b.WriteString(fmt.Sprintf("LocalCI Review: %s\n", res.Summary))
	}
	byFile := map[string][]Finding{}
	var files []string
	for _, f := range res.Findings {
		if _, ok := byFile[f.File]; !ok {
			files = append(files, f.File)
		}
		byFile[f.File] = append(byFile[f.File], f)
	}
	sort.Strings(files)
	for _, file := range files {
		b.WriteString("\n" + file + "\n")
		for _, f := range byFile[file] {
			state := ""
			if f.State == StateNeedsValidation {
				state = " (needs validation: " + f.MissingFact + ")"
			}
			b.WriteString(fmt.Sprintf("  [%s] line %d: %s (%s, %s, confidence %.2f)%s\n",
				f.Severity, f.Line, f.Title, f.ID, f.Source, f.Confidence, state))
			if f.Evidence != "" {
				b.WriteString("      " + strings.TrimSpace(f.Evidence) + "\n")
			}
			if f.Suggestion != "" {
				b.WriteString("      fix: " + strings.TrimSpace(f.Suggestion) + "\n")
			}
			if f.FixNote != "" {
				b.WriteString("      " + f.FixNote + "\n")
			}
		}
	}
	if len(res.Checks) > 0 {
		b.WriteString("\nPre-merge checks:\n")
		for _, c := range res.Checks {
			icon := map[string]string{CheckPass: "pass", CheckFail: "FAIL", CheckSkip: "skip"}[c.Status]
			req := ""
			if c.Required {
				req = " (required)"
			}
			detail := ""
			if c.Detail != "" {
				detail = " — " + c.Detail
			}
			b.WriteString(fmt.Sprintf("  [%s] %s%s%s\n", icon, c.Name, req, detail))
		}
		if res.ReviewState != "" {
			b.WriteString("Review state: " + res.ReviewState + "\n")
		}
	}
	for _, hint := range res.EscalationHint {
		b.WriteString("\nNote: " + hint + "\n")
	}
	if res.ContextUsed {
		b.WriteString(fmt.Sprintf("\nRepository context: %d snippet(s) retrieved from the local index.\n", res.ContextSnippets))
	}
	if len(res.FilesSkipped) > 0 {
		b.WriteString(fmt.Sprintf("\nSkipped %d file(s): %s\n", len(res.FilesSkipped), strings.Join(res.FilesSkipped, ", ")))
	}
	return b.String()
}

// FormatJSON renders the machine-readable report (secret-scrubbed).
// The envelope carries schema_version (findings contract 1.0,
// docs/findings-schema-1.0.json) so consumers can pin the shape.
func FormatJSON(res Result) (string, error) {
	res = scrubResult(res)
	res.SchemaVersion = FindingsSchemaVersion
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}

// SaveLastReview stores the result for --dismiss lookups. The
// stored copy is secret-scrubbed: .localci/last-review.json must
// not become a second home for a leaked credential. It carries
// the same schema_version envelope as FormatJSON.
func SaveLastReview(dir string, res Result) error {
	res = scrubResult(res)
	res.SchemaVersion = FindingsSchemaVersion
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	return writeRepoFileSafe(dir, ".localci/last-review.json", data, 0o644)
}

// LoadLastReview reads the stored result, if any.
func LoadLastReview(dir string) (Result, error) {
	var res Result
	data, err := readBoundedFile(LastReviewPath(dir), 32<<20, true)
	if err != nil {
		return res, err
	}
	err = json.Unmarshal(data, &res)
	return res, err
}

// ApplyFixes applies confirmed findings' suggestions to files on
// disk. A fix is applied only when the current line still matches
// the finding's evidence — a stale suggestion never lands blind.
// Returns applied and skipped finding IDs.
func ApplyFixes(dir string, res Result) (applied, skipped []string, err error) {
	applied, skipped, _, err = ApplyFixesDetailed(dir, res)
	return applied, skipped, err
}

// ApplyFixesDetailed is ApplyFixes plus human warnings for
// safety skips (symlink targets, paths outside the repo, empty
// evidence, rejected suggestions).
//
// Trust boundaries: finding file paths are model/diff-controlled,
// so writes go through safeJoin, symlink targets are refused,
// findings with empty evidence never apply (no blind writes), and
// suggestions pass the size/fence sanitiser at apply time.
func ApplyFixesDetailed(dir string, res Result) (applied, skipped, warnings []string, err error) {
	byFile := map[string][]Finding{}
	for _, f := range res.Findings {
		if f.State == StateConfirmed && f.Suggestion != "" {
			byFile[f.File] = append(byFile[f.File], f)
		}
	}
	for file, findings := range byFile {
		if !validRepoPath(file) {
			for _, f := range findings {
				skipped = append(skipped, f.ID)
			}
			warnings = append(warnings, fmt.Sprintf("skipped fixes for %q: path is outside the repository", file))
			continue
		}
		if symlinkComponent(dir, file) {
			for _, f := range findings {
				skipped = append(skipped, f.ID)
			}
			warnings = append(warnings, fmt.Sprintf("skipped fixes for %s: refusing to write through a symlink", file))
			continue
		}
		content, rerr := readRepoFileBounded(dir, file, maxChangeFileBytes)
		if rerr != nil {
			for _, f := range findings {
				skipped = append(skipped, f.ID)
			}
			continue
		}
		lines := strings.Split(content, "\n")
		// Apply bottom-up so line numbers stay valid.
		sort.Slice(findings, func(i, j int) bool { return findings[i].Line > findings[j].Line })
		changed := false
		for _, f := range findings {
			sugg, ok := sanitizeSuggestion(f.Suggestion)
			if !ok {
				skipped = append(skipped, f.ID)
				warnings = append(warnings, fmt.Sprintf("skipped fix %s for %s: suggestion rejected (oversized or contains markdown fences)", f.ID, file))
				continue
			}
			end := f.EndLine
			if end < f.Line {
				end = f.Line
			}
			if f.Line < 1 || end > len(lines) {
				skipped = append(skipped, f.ID)
				continue
			}
			if normalizeCode(f.Evidence) == "" {
				skipped = append(skipped, f.ID)
				warnings = append(warnings, fmt.Sprintf("skipped fix %s for %s: finding has no evidence to check against", f.ID, file))
				continue
			}
			current := strings.Join(lines[f.Line-1:end], "\n")
			if !evidenceMatches(current, f.Evidence) {
				skipped = append(skipped, f.ID)
				continue
			}
			suggLines := strings.Split(sugg, "\n")
			newLines := append([]string{}, lines[:f.Line-1]...)
			newLines = append(newLines, suggLines...)
			newLines = append(newLines, lines[end:]...)
			lines = newLines
			applied = append(applied, f.ID)
			changed = true
		}
		if changed {
			if werr := writeRepoFileSafe(dir, file, []byte(strings.Join(lines, "\n")), 0o644); werr != nil {
				return applied, skipped, warnings, werr
			}
		}
	}
	sort.Strings(applied)
	sort.Strings(skipped)
	sort.Strings(warnings)
	return applied, skipped, warnings, nil
}
