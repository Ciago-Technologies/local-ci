package review

import (
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
)

// RunLinters runs project linters/formatters found on PATH over the
// changed files and returns their findings as deterministic
// findings. Missing tools are skipped silently — the deterministic
// rule pack still runs.
//
// Linters execute over repo-controlled input, so they run with a
// scrubbed environment (no CI tokens), a timeout, and "--" before
// file lists; diff paths starting with "-" are refused outright
// (option injection via crafted filenames).
//
// RunLinters is the local mode: the user reviews their own code, so
// project linter configs load normally. PR/serve mode must use
// RunLintersMode with prMode=true — there the checkout is untrusted
// MR-head code and no head config or head code may execute (see
// RunLintersMode).
func RunLinters(dir string, cs ChangeSet) []Finding {
	return RunLintersMode(dir, cs, false)
}

// RunLintersMode is RunLinters with an explicit trust mode. In PR
// mode (prMode=true) the checkout is untrusted MR-head code, so
// every linter is constrained so head content is only ever parsed,
// never loaded or executed:
//
//   - eslint: --no-config-lookup. A flat eslint.config.js (or
//     .eslintrc.js) is JavaScript; loading it executes MR code as
//     the review user. With lookup disabled ESLint uses its
//     default config (parse errors still surface; project rules
//     do not run — a base-ref config was rejected because its
//     imports would resolve into head node_modules). The flag
//     exists since ESLint 8.57; older versions reject it and
//     produce no findings, which fails closed — the config is
//     never loaded either way.
//   - ruff: --isolated --no-fix. Ruff config is data-only (no
//     plugin execution), but a head pyproject.toml/ruff.toml
//     could still enable autofix writes or redirect cache/output
//     paths; isolated mode ignores head config entirely.
//   - staticcheck and golangci-lint: skipped in PR mode. Both
//     load and type-check packages through the Go toolchain over
//     the head tree (go list, module resolution), and
//     golangci-lint additionally loads custom-linter plugin .so
//     files named in a head .golangci.yml — direct code execution
//     from head config. No flag set makes that safe, so the
//     deterministic rule pack carries Go findings in PR mode.
//   - gofmt: runs in both modes. It is a pure parser/formatter
//     with no config file and no code loading.
func RunLintersMode(dir string, cs ChangeSet, prMode bool) []Finding {
	var out []Finding
	var goFiles, jsFiles, pyFiles []string
	changed := map[string]map[int]bool{}
	for _, fd := range cs.Files {
		changed[fd.Path] = fd.AddedSet()
		if strings.HasPrefix(fd.Path, "-") || !validRepoPath(fd.Path) {
			continue
		}
		switch {
		case strings.HasSuffix(fd.Path, ".go"):
			goFiles = append(goFiles, fd.Path)
		case strings.HasSuffix(fd.Path, ".js"), strings.HasSuffix(fd.Path, ".ts"),
			strings.HasSuffix(fd.Path, ".jsx"), strings.HasSuffix(fd.Path, ".tsx"):
			jsFiles = append(jsFiles, fd.Path)
		case strings.HasSuffix(fd.Path, ".py"):
			pyFiles = append(pyFiles, fd.Path)
		}
	}
	// Only report linter findings on added lines: pre-existing
	// issues in untouched code are not this change's fault.
	// File-level findings (ContextOnly, e.g. gofmt on a file
	// with no added lines) are exempt from the line filter.
	keep := func(fs []Finding) []Finding {
		var kept []Finding
		for _, f := range fs {
			if f.ContextOnly {
				kept = append(kept, f)
				continue
			}
			if lines, ok := changed[f.File]; ok && lines[f.Line] {
				kept = append(kept, f)
			}
		}
		return kept
	}
	byPath := map[string]FileDiff{}
	for _, fd := range cs.Files {
		byPath[fd.Path] = fd
	}

	if len(goFiles) > 0 {
		if _, err := exec.LookPath("gofmt"); err == nil {
			out = append(out, keep(runGofmt(dir, goFiles, byPath))...)
		}
		// staticcheck/golangci-lint load packages (and, for
		// golangci-lint, config-named plugin .so files) from the
		// tree: local mode only, never over untrusted PR head.
		if !prMode {
			if _, err := exec.LookPath("staticcheck"); err == nil {
				out = append(out, keep(runStaticcheck(dir))...)
			}
			if _, err := exec.LookPath("golangci-lint"); err == nil {
				out = append(out, keep(runGolangci(dir))...)
			}
		}
	}
	if len(jsFiles) > 0 {
		if _, err := exec.LookPath("eslint"); err == nil {
			out = append(out, keep(runESLint(dir, jsFiles, prMode))...)
		}
	}
	if len(pyFiles) > 0 {
		if _, err := exec.LookPath("ruff"); err == nil {
			out = append(out, keep(runRuff(dir, pyFiles, prMode))...)
		}
	}
	return out
}

func linterFinding(tool, file string, line int, sev Severity, category, title, evidence string) Finding {
	f := Finding{
		File: file, Line: line, Severity: sev, Confidence: 0.95,
		Category: category, Title: title, Evidence: evidence,
		Source: "linter:" + tool, State: StateConfirmed,
	}
	f.ComputeID()
	return f
}

func runGofmt(dir string, files []string, byPath map[string]FileDiff) []Finding {
	args := append([]string{"-l", "--"}, files...)
	out, err := runScrubbed(linterTimeout, dir, "gofmt", scrubbedEnv(), args...)
	if err != nil {
		return nil
	}
	var findings []Finding
	for _, f := range strings.Fields(string(out)) {
		// Anchor at the file's first added line so the finding
		// survives the added-line filter and lands in the diff;
		// files with no added lines get a file-level
		// (ContextOnly) finding instead of a line-1 anchor that
		// the filter would silently drop.
		line := 1
		evidence := f
		contextOnly := true
		if fd, ok := byPath[f]; ok && len(fd.AddedLines) > 0 {
			line = fd.AddedLines[0].Line
			for _, al := range fd.AddedLines {
				if al.Line < line {
					line = al.Line
				}
			}
			evidence = fd.LineText(line)
			if evidence == "" {
				evidence = f
			}
			contextOnly = false
		}
		finding := linterFinding("gofmt", f, line, SeverityInfo,
			"formatting", "File is not gofmt-formatted (run gofmt -w)", evidence)
		finding.ContextOnly = contextOnly
		finding.ComputeID()
		findings = append(findings, finding)
	}
	return findings
}

type staticcheckIssue struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Location struct {
		File string `json:"file"`
		Line int    `json:"line"`
	} `json:"location"`
}

func parseStaticcheck(data []byte, dir string) []Finding {
	var out []Finding
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var iss staticcheckIssue
		if json.Unmarshal([]byte(line), &iss) != nil {
			continue
		}
		rel, err := filepath.Rel(dir, iss.Location.File)
		if err != nil {
			rel = iss.Location.File
		}
		out = append(out, linterFinding("staticcheck", rel, iss.Location.Line,
			SeverityWarning, "staticcheck:"+iss.Code, iss.Message, iss.Code))
	}
	return out
}

func runStaticcheck(dir string) []Finding {
	out, _ := runScrubbed(linterTimeout, dir, "staticcheck", goToolEnv(), "-f", "json", "./...") // non-zero exit means issues found
	return parseStaticcheck(out, dir)
}

type golangciReport struct {
	Issues []struct {
		FromLinter string `json:"FromLinter"`
		Text       string `json:"Text"`
		Pos        struct {
			Filename string `json:"Filename"`
			Line     int    `json:"Line"`
		} `json:"Pos"`
	} `json:"Issues"`
}

func parseGolangci(data []byte) []Finding {
	var rep golangciReport
	if json.Unmarshal(data, &rep) != nil {
		return nil
	}
	var out []Finding
	for _, iss := range rep.Issues {
		out = append(out, linterFinding("golangci-lint", iss.Pos.Filename, iss.Pos.Line,
			SeverityWarning, "golangci:"+iss.FromLinter, iss.Text, iss.FromLinter))
	}
	return out
}

func runGolangci(dir string) []Finding {
	out, _ := runScrubbed(linterTimeout, dir, "golangci-lint", goToolEnv(), "run", "--out-format", "json", "./...")
	return parseGolangci(out)
}

type eslintFile struct {
	FilePath string `json:"filePath"`
	Messages []struct {
		Line     int    `json:"line"`
		Severity int    `json:"severity"`
		Message  string `json:"message"`
		RuleID   string `json:"ruleId"`
	} `json:"messages"`
}

func parseESLint(data []byte, dir string) []Finding {
	var files []eslintFile
	if json.Unmarshal(data, &files) != nil {
		return nil
	}
	var out []Finding
	for _, f := range files {
		rel, err := filepath.Rel(dir, f.FilePath)
		if err != nil {
			rel = f.FilePath
		}
		for _, m := range f.Messages {
			// ESLint severity 2 (error) maps to warning, not
			// critical — critical is reserved for security
			// rules. Severity 1 (warn) maps to info.
			sev := SeverityInfo
			if m.Severity == 2 {
				sev = SeverityWarning
				if m.RuleID == "no-eval" || m.RuleID == "no-implied-eval" ||
					strings.HasPrefix(m.RuleID, "no-unsanitized/") ||
					strings.HasPrefix(m.RuleID, "security/") {
					sev = SeverityCritical
				}
			}
			out = append(out, linterFinding("eslint", rel, m.Line, sev,
				"eslint:"+m.RuleID, m.Message, m.RuleID))
		}
	}
	return out
}

func runESLint(dir string, files []string, prMode bool) []Finding {
	var args []string
	if prMode {
		// Never load MR-head eslint.config.js/.eslintrc.js: flat
		// and legacy JS configs execute on load. Default config
		// only; older ESLint without the flag errors out and
		// yields no findings (fail closed).
		args = append(args, "--no-config-lookup")
	}
	args = append(args, "-f", "json", "--")
	args = append(args, files...)
	out, _ := runScrubbed(linterTimeout, dir, "eslint", scrubbedEnv(), args...)
	return parseESLint(out, dir)
}

type ruffIssue struct {
	Code     string `json:"code"`
	Message  string `json:"message"`
	Filename string `json:"filename"`
	Location struct {
		Row int `json:"row"`
	} `json:"location"`
}

func parseRuff(data []byte, dir string) []Finding {
	var issues []ruffIssue
	if json.Unmarshal(data, &issues) != nil {
		return nil
	}
	var out []Finding
	for _, iss := range issues {
		rel, err := filepath.Rel(dir, iss.Filename)
		if err != nil {
			rel = iss.Filename
		}
		out = append(out, linterFinding("ruff", rel, iss.Location.Row,
			SeverityWarning, "ruff:"+iss.Code, iss.Message, iss.Code))
	}
	return out
}

func runRuff(dir string, files []string, prMode bool) []Finding {
	args := []string{"check", "--output-format", "json"}
	if prMode {
		// Ignore head pyproject.toml/ruff.toml (autofix, cache
		// and output redirection) and never write fixes.
		args = append(args, "--isolated", "--no-fix")
	}
	args = append(args, "--")
	args = append(args, files...)
	out, _ := runScrubbed(linterTimeout, dir, "ruff", scrubbedEnv(), args...)
	return parseRuff(out, dir)
}
