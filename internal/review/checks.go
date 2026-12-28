package review

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// Pre-merge checks (Phase 3): deterministic pass/fail gates over
// the change set and PR metadata, in the CodeRabbit pre-merge
// checks tradition. Checks never call the model. A check whose
// inputs are unavailable (no PR metadata in local mode, no index)
// reports "skip" rather than guessing. Required checks that fail
// drive the REQUEST_CHANGES review state.

func checkEnabled(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func (c ChecksConfig) required(name string) bool {
	for _, r := range c.Required {
		if r == name {
			return true
		}
	}
	return false
}

var todoRe = regexp.MustCompile(`\b(TODO|FIXME|XXX|HACK)\b`)

// RunChecks evaluates the configured pre-merge checks. dir is the
// repo root (for changelog existence); meta carries PR title/body
// (empty in local mode); ix may be nil (test-coverage check then
// skips). findings supplies the missing-test-update signal.
func RunChecks(cfg Config, cs ChangeSet, meta PRMeta, ix *Index, findings []Finding, dir string) []CheckResult {
	cc := cfg.Checks
	var out []CheckResult
	add := func(name, status, detail string) {
		out = append(out, CheckResult{Name: name, Status: status, Detail: detail, Required: cc.required(name)})
	}

	// Title format.
	switch {
	case cc.TitleRegex == "":
		add(CheckTitle, CheckSkip, "no title_regex configured")
	case meta.Title == "":
		add(CheckTitle, CheckSkip, "no PR title available (local mode)")
	default:
		re, err := regexp.Compile(cc.TitleRegex)
		if err != nil {
			add(CheckTitle, CheckFail, "invalid title_regex: "+err.Error())
		} else if re.MatchString(meta.Title) {
			add(CheckTitle, CheckPass, "")
		} else {
			add(CheckTitle, CheckFail, fmt.Sprintf("title %q does not match %s", meta.Title, cc.TitleRegex))
		}
	}

	// Description non-empty.
	switch {
	case !checkEnabled(cc.RequireDescription, true):
		add(CheckDescription, CheckSkip, "disabled in config")
	case meta.Title == "" && meta.Body == "":
		add(CheckDescription, CheckSkip, "no PR metadata available (local mode)")
	case strings.TrimSpace(meta.Body) == "":
		add(CheckDescription, CheckFail, "PR description is empty")
	default:
		add(CheckDescription, CheckPass, "")
	}

	// Changelog updated when code changes.
	switch {
	case !hasCodeChange(cs):
		add(CheckChangelog, CheckSkip, "no code changes")
	case dir != "" && !repoFileExists(dir, cc.ChangelogPath):
		add(CheckChangelog, CheckSkip, cc.ChangelogPath+" not present in repo")
	case changelogTouched(cs, cc.ChangelogPath):
		add(CheckChangelog, CheckPass, "")
	default:
		add(CheckChangelog, CheckFail, cc.ChangelogPath+" was not updated")
	}

	// No leftover TODO/FIXME added.
	if !checkEnabled(cc.NoTODO, true) {
		add(CheckTODO, CheckSkip, "disabled in config")
	} else {
		var hits []string
		for _, fd := range cs.Files {
			for _, al := range fd.AddedLines {
				if todoRe.MatchString(al.Text) {
					hits = append(hits, fmt.Sprintf("%s:%d", fd.Path, al.Line))
				}
			}
		}
		if len(hits) == 0 {
			add(CheckTODO, CheckPass, "")
		} else {
			shown := hits
			if len(shown) > 5 {
				shown = append(shown[:5], fmt.Sprintf("+%d more", len(hits)-5))
			}
			add(CheckTODO, CheckFail, "TODO/FIXME added at "+strings.Join(shown, ", "))
		}
	}

	// Changed exported symbols have associated test changes
	// (reuses the missing-test-update signal).
	switch {
	case !checkEnabled(cc.TestCoverage, true):
		add(CheckTests, CheckSkip, "disabled in config")
	case ix == nil:
		add(CheckTests, CheckSkip, "repo index unavailable")
	default:
		missing := 0
		for _, f := range findings {
			if f.Source == "rule:cross-file/missing-test-update" {
				missing++
			}
		}
		exported := changedExportedSymbols(cs, ix)
		withTests := 0
		for _, s := range exported {
			if ix.TestFileFor(s.File) != "" {
				withTests++
			}
		}
		switch {
		case missing > 0:
			add(CheckTests, CheckFail, fmt.Sprintf("%d changed exported symbol(s) without test updates", missing))
		case len(exported) == 0:
			add(CheckTests, CheckSkip, "no exported symbols changed")
		case withTests == 0:
			add(CheckTests, CheckSkip, "no associated test files for changed exported symbols")
		default:
			add(CheckTests, CheckPass, fmt.Sprintf("%d exported symbol(s) changed with tests updated", withTests))
		}
	}

	// Binary files added (warning by default: fails the check
	// but is not required unless configured).
	if !checkEnabled(cc.BinaryFiles, true) {
		add(CheckBinary, CheckSkip, "disabled in config")
	} else {
		var bins []string
		for _, s := range cs.Skipped {
			if strings.HasSuffix(s, "(binary file)") {
				bins = append(bins, strings.TrimSuffix(s, " (binary file)"))
			}
		}
		for _, p := range cs.BinaryFiles {
			bins = append(bins, p)
		}
		if len(bins) == 0 {
			add(CheckBinary, CheckPass, "")
		} else {
			add(CheckBinary, CheckFail, "binary file(s) added: "+strings.Join(bins, ", "))
		}
	}
	return out
}

// repoFileExists reports whether a repo-relative path exists as
// a regular file inside dir (config-controlled paths like the
// changelog location cannot probe outside the repo).
func repoFileExists(dir, path string) bool {
	joined, err := safeJoin(dir, path)
	if err != nil {
		return false
	}
	info, err := os.Lstat(joined)
	return err == nil && info.Mode().IsRegular()
}

func hasCodeChange(cs ChangeSet) bool {
	for _, fd := range cs.Files {
		if langOf(fd.Path) != "" && langOf(fd.Path) != "docs" {
			return true
		}
	}
	return false
}

func changelogTouched(cs ChangeSet, changelogPath string) bool {
	for _, fd := range cs.Files {
		if fd.Path == changelogPath {
			return true
		}
	}
	for _, s := range cs.Skipped {
		if strings.HasPrefix(s, changelogPath+" ") {
			return true
		}
	}
	return false
}

func changedExportedSymbols(cs ChangeSet, ix *Index) []Symbol {
	var out []Symbol
	for _, fd := range cs.Files {
		if isTestPath(fd.Path) {
			continue
		}
		for _, s := range ix.ChangedSymbols(fd) {
			if s.Exported {
				out = append(out, s)
			}
		}
	}
	return out
}

// RequiredCheckFailed reports whether any required check failed.
func RequiredCheckFailed(checks []CheckResult) bool {
	for _, c := range checks {
		if c.Required && c.Status == CheckFail {
			return true
		}
	}
	return false
}

// AnyCheckFailed reports whether any check failed.
func AnyCheckFailed(checks []CheckResult) bool {
	for _, c := range checks {
		if c.Status == CheckFail {
			return true
		}
	}
	return false
}

// DecideReviewState maps a result + checks to the PR review
// state. REQUEST_CHANGES fires on confirmed findings at/above
// the configured severity, or on a required check failure
// (unless request_changes_on is "never"). APPROVE requires the
// explicit approve_when_clean opt-in plus zero confirmed
// findings and no failed checks. Otherwise COMMENT.
func DecideReviewState(res Result, cfg Config) string {
	if cfg.RequestChangesOn != "never" {
		threshold := SeverityCritical
		if cfg.RequestChangesOn == "warning" {
			threshold = SeverityWarning
		}
		for _, f := range res.Findings {
			if f.State == StateConfirmed && f.Severity.Rank() >= threshold.Rank() {
				return "REQUEST_CHANGES"
			}
		}
		if RequiredCheckFailed(res.Checks) {
			return "REQUEST_CHANGES"
		}
	}
	// Never auto-approve on a model-only clean bill that the
	// model never actually gave: provider unavailable is not
	// "clean", however the opt-in is set.
	if cfg.ApproveWhenClean && !res.ModelUnavailable {
		confirmed := 0
		needsValidation := 0
		for _, f := range res.Findings {
			if f.State == StateConfirmed {
				confirmed++
			}
			if f.State == StateNeedsValidation && f.Severity.Rank() >= SeverityWarning.Rank() {
				needsValidation++
			}
		}
		// Never approve over an unresolved needs-validation
		// finding at warning+: "cannot decide" is not "clean".
		if confirmed == 0 && needsValidation == 0 && !AnyCheckFailed(res.Checks) {
			return "APPROVE"
		}
	}
	return "COMMENT"
}
