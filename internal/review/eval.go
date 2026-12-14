package review

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// EvalCase is one golden fixture: a diff, the new file contents, the
// model findings to simulate, and the expected true findings.
type EvalCase struct {
	Name      string
	Diff      string
	Files     map[string]string // path -> new content (post-change repo state)
	BaseFiles map[string]string // path -> pre-change content (cross-file rules)
	Provider  EvalProviderSpec
	Expected  []ExpectedFinding
}

// ExpectedFinding is one annotated ground-truth issue.
type ExpectedFinding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Category string `json:"category"`
}

// EvalProviderSpec is the canned model behaviour for a fixture.
type EvalProviderSpec struct {
	Findings []Finding          `json:"findings"`
	Verdicts map[string]Verdict `json:"verdicts"` // by category; default confirmed
	// FramedVerdicts, when set for a category, makes the fake
	// provider a FramedVerifier: category → framing → verdict.
	// Verifier fixtures use it to replay dual-framing outcomes
	// (e.g. a bogus refute-framed rejection against a confirm).
	FramedVerdicts map[string]map[string]Verdict `json:"framed_verdicts,omitempty"`
}

// EvalScore holds precision/recall for one case or the aggregate.
type EvalScore struct {
	Case      string  `json:"case"`
	TP        int     `json:"tp"`
	FP        int     `json:"fp"`
	FN        int     `json:"fn"`
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	F1        float64 `json:"f1"`
}

// fakeProvider replays canned findings/verdicts for eval and tests.
type fakeProvider struct {
	spec EvalProviderSpec
}

func (f fakeProvider) Review(ctx context.Context, req ReviewRequest) ([]Finding, error) {
	ctxFiles := map[string]bool{}
	for _, p := range req.ContextFiles {
		ctxFiles[p] = true
	}
	var out []Finding
	for _, finding := range f.spec.Findings {
		inChunk := finding.File == req.Chunk.File &&
			finding.Line >= req.Chunk.StartLine && finding.Line <= req.Chunk.EndLine
		// A finding citing a context file is returned when that
		// file was sent as context for this chunk.
		inContext := finding.File != req.Chunk.File && ctxFiles[finding.File]
		if inChunk || inContext {
			cp := finding
			cp.Source = "model"
			if cp.State == "" {
				cp.State = StateConfirmed
			}
			cp.ComputeID()
			out = append(out, cp)
		}
	}
	return out, nil
}

func (f fakeProvider) Verify(ctx context.Context, finding Finding, fileContent string) (Verdict, error) {
	if v, ok := f.spec.Verdicts[finding.Category]; ok {
		return v, nil
	}
	return Verdict{Verdict: StateConfirmed}, nil
}

// framedFakeProvider adds dual-framing verdicts on top of
// fakeProvider. RunEval uses it when a fixture declares
// framed_verdicts, so the pipeline takes the FramedVerifier
// path exactly as it does for the HTTP provider.
type framedFakeProvider struct{ fakeProvider }

func (f framedFakeProvider) VerifyFramed(ctx context.Context, finding Finding, fileContent, extra, framing string) (Verdict, error) {
	if byFraming, ok := f.spec.FramedVerdicts[finding.Category]; ok {
		if v, ok := byFraming[framing]; ok {
			return v, nil
		}
	}
	return f.Verify(ctx, finding, fileContent)
}

// LoadEvalCases reads fixture cases from a directory. Each case is a
// subdirectory containing diff.patch, expected.json, provider.json
// and files/ with new file contents. An optional base/ directory
// holds pre-change file versions for cross-file rules. files/ may
// include context files that are not part of the diff (callers,
// tests) — they feed the repo index.
func LoadEvalCases(dir string) ([]EvalCase, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var cases []EvalCase
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		caseDir := filepath.Join(dir, e.Name())
		c := EvalCase{Name: e.Name(), Files: map[string]string{}, BaseFiles: map[string]string{}}
		diff, err := readBoundedFile(filepath.Join(caseDir, "diff.patch"), 4<<20, true)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", e.Name(), err)
		}
		c.Diff = string(diff)
		exp, err := readBoundedFile(filepath.Join(caseDir, "expected.json"), 4<<20, true)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", e.Name(), err)
		}
		if err := json.Unmarshal(exp, &c.Expected); err != nil {
			return nil, fmt.Errorf("case %s expected.json: %w", e.Name(), err)
		}
		prov, err := readBoundedFile(filepath.Join(caseDir, "provider.json"), 4<<20, true)
		if err != nil {
			return nil, fmt.Errorf("case %s: %w", e.Name(), err)
		}
		if err := json.Unmarshal(prov, &c.Provider); err != nil {
			return nil, fmt.Errorf("case %s provider.json: %w", e.Name(), err)
		}
		loadTree := func(sub string, into map[string]string) {
			root := filepath.Join(caseDir, sub)
			_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
					return nil
				}
				rel, rerr := filepath.Rel(root, path)
				if rerr != nil || !validRepoPath(filepath.ToSlash(rel)) {
					return nil
				}
				joined, jerr := safeJoin(root, filepath.ToSlash(rel))
				if jerr != nil {
					return nil
				}
				data, rerr := readBoundedFile(joined, 2<<20, true)
				if rerr == nil {
					into[filepath.ToSlash(rel)] = string(data)
				}
				return nil
			})
		}
		loadTree("files", c.Files)
		loadTree("base", c.BaseFiles)
		cases = append(cases, c)
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].Name < cases[j].Name })
	return cases, nil
}

// RunEval runs the pipeline over every case and scores it. A finding
// matches an expectation when file and category match and lines are
// within 2. Only confirmed findings count as predictions.
func RunEval(ctx context.Context, cases []EvalCase, cfg Config) ([]EvalScore, EvalScore, error) {
	var scores []EvalScore
	agg := EvalScore{Case: "aggregate"}
	for _, c := range cases {
		cs := BuildChangeSetFromFiles(c.Diff, c.Files, cfg)
		var provider Provider = fakeProvider{spec: c.Provider}
		if len(c.Provider.FramedVerdicts) > 0 {
			provider = framedFakeProvider{fakeProvider{spec: c.Provider}}
		}
		pipe := &Pipeline{
			Cfg:          cfg,
			Provider:     provider,
			Index:        BuildIndexFromContents(c.Files, cfg),
			BaseContents: c.BaseFiles,
		}
		res, err := pipe.Run(ctx, cs)
		if err != nil {
			return nil, agg, fmt.Errorf("case %s: %w", c.Name, err)
		}
		score := ScoreCase(c.Name, res.Findings, c.Expected)
		scores = append(scores, score)
		agg.TP += score.TP
		agg.FP += score.FP
		agg.FN += score.FN
	}
	agg.Precision, agg.Recall, agg.F1 = prf(agg.TP, agg.FP, agg.FN)
	return scores, agg, nil
}

// BuildChangeSetFromFiles builds a change set from a diff string and
// in-memory file contents (eval fixtures, PR API diffs).
func BuildChangeSetFromFiles(diff string, contents map[string]string, cfg Config) ChangeSet {
	parsed, perr := ParseUnifiedDiffChecked(diff)
	cs := ChangeSet{}
	if perr != nil {
		cs.ParseError = perr.Error()
		cs.Skipped = append(cs.Skipped, "diff ("+perr.Error()+")")
		cs.Tier = RiskTierFor(0, 0, false)
		return cs
	}
	sensitive := false
	for _, fd := range parsed {
		if fd.Binary {
			cs.BinaryFiles = append(cs.BinaryFiles, fd.Path)
		}
		if !validRepoPath(fd.Path) {
			cs.Skipped = append(cs.Skipped, fd.Path+" (path outside repo, skipped for safety)")
			continue
		}
		if fd.Deleted && len(fd.AddedLines) == 0 {
			cs.DeletedFiles = append(cs.DeletedFiles, fd.Path)
		}
		if content, ok := contents[fd.Path]; ok {
			fd.Content = content
		}
		if !cfg.Included(fd.Path) {
			cs.Skipped = append(cs.Skipped, fd.Path+" (config exclude)")
			continue
		}
		if reason := skipReason(fd); reason != "" {
			cs.Skipped = append(cs.Skipped, fd.Path+" ("+reason+")")
			continue
		}
		cs.Files = append(cs.Files, fd)
		cs.TotalAdded += len(fd.AddedLines)
		if SensitivePath(fd.Path) {
			sensitive = true
		}
	}
	cs.Tier = RiskTierFor(cs.TotalAdded, len(cs.Files), sensitive)
	cs.Tier = EscalateTierForGuardRemoval(cs.Tier, cs.Files)
	return cs
}

// ScoreCase computes TP/FP/FN for one case.
func ScoreCase(name string, findings []Finding, expected []ExpectedFinding) EvalScore {
	matched := make([]bool, len(expected))
	tp, fp := 0, 0
	for _, f := range findings {
		if f.State != StateConfirmed {
			continue
		}
		hit := false
		for i, e := range expected {
			if matched[i] {
				continue
			}
			if f.File == e.File && f.Category == e.Category && abs(f.Line-e.Line) <= 2 {
				matched[i] = true
				hit = true
				break
			}
		}
		if hit {
			tp++
		} else {
			fp++
		}
	}
	fn := 0
	for _, m := range matched {
		if !m {
			fn++
		}
	}
	p, r, f1 := prf(tp, fp, fn)
	return EvalScore{Case: name, TP: tp, FP: fp, FN: fn, Precision: p, Recall: r, F1: f1}
}

func prf(tp, fp, fn int) (float64, float64, float64) {
	p, r := 1.0, 1.0
	if tp+fp > 0 {
		p = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		r = float64(tp) / float64(tp+fn)
	}
	f1 := 0.0
	if p+r > 0 {
		f1 = 2 * p * r / (p + r)
	}
	return p, r, f1
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// FormatEval renders eval scores as a table.
func FormatEval(scores []EvalScore, agg EvalScore) string {
	out := fmt.Sprintf("%-24s %4s %4s %4s %10s %8s %6s\n", "case", "TP", "FP", "FN", "precision", "recall", "F1")
	for _, s := range scores {
		out += fmt.Sprintf("%-24s %4d %4d %4d %10.2f %8.2f %6.2f\n", s.Case, s.TP, s.FP, s.FN, s.Precision, s.Recall, s.F1)
	}
	out += fmt.Sprintf("%-24s %4d %4d %4d %10.2f %8.2f %6.2f\n", agg.Case, agg.TP, agg.FP, agg.FN, agg.Precision, agg.Recall, agg.F1)
	out += "\nFixture numbers only — seeded issues with a fake provider; not a real-world accuracy claim.\n"
	return out
}
