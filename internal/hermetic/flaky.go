package hermetic

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// FlakyEntry is one test or job that both passed and failed
// under an identical group identity: fingerprint hash, git
// commit, image, command, env hash and working-tree hash —
// same environment, same code, same invocation, different
// outcome. That is the definition of flaky here; a failure
// that appears after any of those change is a real failure,
// not flakiness.
type FlakyEntry struct {
	Kind            string    `json:"kind"` // "test" or "job"
	Name            string    `json:"name"`
	Package         string    `json:"package,omitempty"`
	FingerprintHash string    `json:"fingerprint_hash"`
	GitCommit       string    `json:"git_commit,omitempty"`
	Image           string    `json:"image,omitempty"`
	Command         string    `json:"command,omitempty"`
	EnvHash         string    `json:"env_hash,omitempty"`
	DirtyHash       string    `json:"dirty_hash,omitempty"`
	Passes          int       `json:"passes"`
	Fails           int       `json:"fails"`
	Flips           int       `json:"flips"` // outcome transitions, chronological
	FirstSeen       time.Time `json:"first_seen"`
	LastSeen        time.Time `json:"last_seen"`
}

// ID is the stable identity used for quarantine matching.
func (e FlakyEntry) ID() string {
	if e.Package != "" {
		return e.Package + "." + e.Name
	}
	return e.Name
}

// groupKey is the full identity two runs must share before
// their outcomes can be compared for flakiness.
type groupKey struct {
	fp, commit, image, command, envHash, dirtyHash string
}

func groupKeyOf(r RunRecord) groupKey {
	return groupKey{
		fp: r.FingerprintHash, commit: r.GitCommit, image: r.Image,
		command: commandKeyOf(r), envHash: r.EnvHash, dirtyHash: r.DirtyHash,
	}
}

func commandKeyOf(r RunRecord) string {
	prefix := "argv\x00"
	if r.Script {
		prefix = "script\x00"
	}
	return prefix + strings.Join(r.Command, "\x00")
}

func (g groupKey) commandDisplay() string {
	s := strings.TrimPrefix(g.command, "argv\x00")
	s = strings.TrimPrefix(s, "script\x00")
	return strings.ReplaceAll(s, "\x00", " ")
}

// DetectFlaky finds tests and jobs that flipped outcome under
// an identical group identity. See DetectFlakyDetailed; this
// form discards warnings.
func DetectFlaky(records []RunRecord, window int) []FlakyEntry {
	entries, _ := DetectFlakyDetailed(records, window)
	return entries
}

// DetectFlakyDetailed is DetectFlaky with warnings. The window
// counts appearances per job (the last `window` fresh runs of
// each job; window <= 0 means all), and the outcome just
// before the window still counts as flip context for the
// first in-window outcome. Cached records are ignored — a
// cache hit is not fresh evidence. Records with an empty
// fingerprint hash or git commit cannot be grouped soundly
// and are excluded with a warning, never silently pooled.
// Runs with incomplete test evidence contribute job outcomes
// but no test outcomes; cached (Go test cache) test results
// and incomplete markers are not test evidence. A test that
// failed and passed within one run (Flaky) counts as one fail
// and one pass.
func DetectFlakyDetailed(records []RunRecord, window int) ([]FlakyEntry, []string) {
	sorted := append([]RunRecord{}, records...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})
	var warnings []string
	noIdentity, incompleteRuns := 0, 0
	byJob := map[string][]RunRecord{}
	var jobOrder []string
	for _, r := range sorted {
		if r.Cached {
			continue
		}
		if r.FingerprintHash == "" || r.GitCommit == "" {
			noIdentity++
			continue
		}
		if r.HasIncompleteEvidence() {
			incompleteRuns++
		}
		if _, ok := byJob[r.Job]; !ok {
			jobOrder = append(jobOrder, r.Job)
		}
		byJob[r.Job] = append(byJob[r.Job], r)
	}
	if noIdentity > 0 {
		warnings = append(warnings,
			fmt.Sprintf("flaky: excluded %d run(s) with no fingerprint hash or git commit — they cannot be grouped soundly", noIdentity))
	}
	if incompleteRuns > 0 {
		warnings = append(warnings,
			fmt.Sprintf("flaky: %d run(s) had incomplete test evidence — their test outcomes were not used as flakiness evidence", incompleteRuns))
	}

	type outcome struct {
		pass bool
		at   time.Time
		idx  int // index within the job's record list
	}
	type seqKey struct {
		g  groupKey
		id string
	}
	var out []FlakyEntry
	collect := func(kind, name, pkg string, g groupKey, outs []outcome, windowStart int) {
		var inWindow []outcome
		var boundary *outcome
		for _, o := range outs {
			if o.idx < windowStart {
				b := o
				boundary = &b
				continue
			}
			inWindow = append(inWindow, o)
		}
		if len(inWindow) == 0 {
			return
		}
		passes, fails, flips := 0, 0, 0
		for i, o := range inWindow {
			if o.pass {
				passes++
			} else {
				fails++
			}
			if i > 0 && o.pass != inWindow[i-1].pass {
				flips++
			}
		}
		if boundary != nil && boundary.pass != inWindow[0].pass {
			flips++ // the transition into the window counts
		}
		if passes == 0 || fails == 0 {
			return
		}
		out = append(out, FlakyEntry{
			Kind: kind, Name: name, Package: pkg,
			FingerprintHash: g.fp, GitCommit: g.commit, Image: g.image,
			Command: g.commandDisplay(), EnvHash: g.envHash, DirtyHash: g.dirtyHash,
			Passes: passes, Fails: fails, Flips: flips,
			FirstSeen: inWindow[0].at, LastSeen: inWindow[len(inWindow)-1].at,
		})
	}

	for _, job := range jobOrder {
		recs := byJob[job]
		windowStart := 0
		if window > 0 && len(recs) > window {
			windowStart = len(recs) - window
		}
		testSeqs := map[seqKey][]outcome{}
		testMeta := map[seqKey]TestResult{}
		jobSeqs := map[groupKey][]outcome{}
		for idx, r := range recs {
			g := groupKeyOf(r)
			jobSeqs[g] = append(jobSeqs[g], outcome{pass: r.Passed(), at: r.Timestamp, idx: idx})
			if r.HasIncompleteEvidence() {
				continue // no trustworthy test outcomes
			}
			for _, tr := range r.Tests {
				if tr.IsMarker() || tr.Cached || tr.Status == StatusSkip {
					continue
				}
				k := seqKey{g, tr.Package + "\x00" + tr.Name}
				testMeta[k] = tr
				switch {
				case tr.Flaky && tr.Status == StatusPass:
					// Failed, then passed on rerun.
					testSeqs[k] = append(testSeqs[k],
						outcome{pass: false, at: r.Timestamp, idx: idx},
						outcome{pass: true, at: r.Timestamp, idx: idx})
				case tr.Flaky && tr.Status == StatusFail:
					// Passed an iteration, failed another.
					testSeqs[k] = append(testSeqs[k],
						outcome{pass: true, at: r.Timestamp, idx: idx},
						outcome{pass: false, at: r.Timestamp, idx: idx})
				default:
					testSeqs[k] = append(testSeqs[k],
						outcome{pass: tr.Status == StatusPass, at: r.Timestamp, idx: idx})
				}
			}
		}
		for k, outs := range testSeqs {
			meta := testMeta[k]
			collect("test", meta.Name, meta.Package, k.g, outs, windowStart)
		}
		for g, outs := range jobSeqs {
			collect("job", job, "", g, outs, windowStart)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Flips != out[j].Flips {
			return out[i].Flips > out[j].Flips
		}
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].ID() < out[j].ID()
	})
	return out, warnings
}

// QuarantineEntry is one quarantined test. The file is
// committed with the code (.localci/quarantine.yaml) so the
// whole team shares one quarantine list, reviewed like any
// other change. Only tests can be quarantined: legacy "job"
// entries are tolerated on load but ignored everywhere.
type QuarantineEntry struct {
	Name      string `yaml:"name" json:"name"`
	Package   string `yaml:"package,omitempty" json:"package,omitempty"`
	Kind      string `yaml:"kind" json:"kind"` // "test" (legacy "job" entries are ignored)
	Flips     int    `yaml:"flips" json:"flips"`
	FirstSeen string `yaml:"first_seen" json:"first_seen"` // RFC3339
	LastSeen  string `yaml:"last_seen" json:"last_seen"`
	Note      string `yaml:"note,omitempty" json:"note,omitempty"`
}

// ID is the stable identity used for matching.
func (e QuarantineEntry) ID() string {
	if e.Package != "" {
		return e.Package + "." + e.Name
	}
	return e.Name
}

type quarantineFile struct {
	Entries []QuarantineEntry `yaml:"entries"`
}

// QuarantinePath is the quarantine file for a repo directory.
func QuarantinePath(dir string) string {
	return filepath.Join(dir, ".localci", "quarantine.yaml")
}

const (
	maxQuarantineBytes   = 256 * 1024
	maxQuarantineEntries = 10000
)

func readBoundedQuarantine(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxQuarantineBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxQuarantineBytes {
		return nil, fmt.Errorf("quarantine %s exceeds %d bytes", path, maxQuarantineBytes)
	}
	return data, nil
}

// LoadQuarantine reads the quarantine list. Missing file =
// empty. See LoadQuarantineDetailed; this form discards
// warnings.
func LoadQuarantine(dir string) ([]QuarantineEntry, error) {
	entries, _, err := LoadQuarantineDetailed(dir)
	return entries, err
}

// LoadQuarantineDetailed reads and validates the quarantine
// list. Entries with an empty name or an unknown kind are
// dropped with a warning; legacy "job" entries are kept in
// the returned list (so callers can note them) but are
// ignored by every consumer, with a warning here.
func LoadQuarantineDetailed(dir string) ([]QuarantineEntry, []string, error) {
	// Quarantine decides exit codes: never read it through a
	// planted symlink, and bound + strict-parse it (unknown
	// fields are an error, not silently ignored gate config).
	if err := checkLocalciSymlinks(QuarantinePath(dir)); err != nil {
		return nil, nil, err
	}
	data, err := readBoundedQuarantine(QuarantinePath(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	var f quarantineFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return nil, nil, fmt.Errorf("parsing %s: %w", QuarantinePath(dir), err)
	}
	if len(f.Entries) > maxQuarantineEntries {
		return nil, nil, fmt.Errorf("quarantine %s has %d entries, exceeding the %d cap", QuarantinePath(dir), len(f.Entries), maxQuarantineEntries)
	}
	var out []QuarantineEntry
	var warnings []string
	for _, e := range f.Entries {
		switch {
		case strings.TrimSpace(e.Name) == "":
			warnings = append(warnings, "quarantine: dropped an entry with an empty name")
		case e.Kind == "job":
			warnings = append(warnings,
				fmt.Sprintf("quarantine: legacy job entry %q ignored — quarantine applies to tests only", e.Name))
			out = append(out, e)
		case e.Kind != "test":
			warnings = append(warnings,
				fmt.Sprintf("quarantine: dropped entry %q with unknown kind %q (must be \"test\")", e.Name, e.Kind))
		default:
			out = append(out, e)
		}
	}
	return out, warnings, nil
}

// SaveQuarantine writes the quarantine list atomically
// (temp file + rename). Only test entries are written; job
// entries are dropped. An entry with an empty name or an
// unknown kind is an error.
func SaveQuarantine(dir string, entries []QuarantineEntry) error {
	var keep []QuarantineEntry
	for _, e := range entries {
		if strings.TrimSpace(e.Name) == "" {
			return fmt.Errorf("quarantine entry with empty name")
		}
		switch e.Kind {
		case "test":
			keep = append(keep, e)
		case "job":
			continue // never written back: quarantine is for tests
		default:
			return fmt.Errorf("quarantine entry %q has unknown kind %q (must be \"test\")", e.Name, e.Kind)
		}
	}
	path := QuarantinePath(dir)
	if err := ensureStateDir(filepath.Dir(path)); err != nil {
		return err
	}
	if err := checkLocalciSymlinks(path); err != nil {
		return err
	}
	data, err := yaml.Marshal(quarantineFile{Entries: keep})
	if err != nil {
		return err
	}
	header := "# LocalCI flaky-test quarantine. Entries here are tests proven\n" +
		"# flaky (passed and failed under the same fingerprint, commit,\n" +
		"# image, command, env and working tree).\n" +
		"# `localci run --quarantine` exits 0 when only these fail and the\n" +
		"# run's test evidence is complete.\n" +
		"# Remove an entry when the flake is fixed; `localci flaky` flags\n" +
		"# entries that have been stable-passing as unquarantine candidates.\n"
	tmp, err := os.CreateTemp(filepath.Dir(path), ".quarantine-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(append([]byte(header), data...)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// MergeQuarantine folds detected flaky tests into the existing
// quarantine list. The minFlips threshold applies per group: a
// test qualifies when any single group identity reaches it
// (flips summed across different environments prove nothing).
// The stored flip count aggregates across groups for display.
// Job-level detections and legacy job entries never produce
// quarantine entries. Existing test entries are updated
// (flips, last_seen) but never removed here — removal is a
// human decision, suggested by StablePassingCandidates.
func MergeQuarantine(existing []QuarantineEntry, detected []FlakyEntry, minFlips int) []QuarantineEntry {
	type agg struct {
		entry     FlakyEntry
		maxFlips  int
		totalFlip int
	}
	byID := map[string]*agg{}
	for _, d := range detected {
		if d.Kind != "test" {
			continue // jobs are reported, never quarantined
		}
		id := d.ID()
		a, ok := byID[id]
		if !ok {
			a = &agg{entry: d}
			byID[id] = a
		}
		if d.Flips > a.maxFlips {
			a.maxFlips = d.Flips
		}
		a.totalFlip += d.Flips
		if d.FirstSeen.Before(a.entry.FirstSeen) {
			a.entry.FirstSeen = d.FirstSeen
		}
		if d.LastSeen.After(a.entry.LastSeen) {
			a.entry.LastSeen = d.LastSeen
		}
	}
	var out []QuarantineEntry
	index := map[string]int{}
	for _, e := range existing {
		if e.Kind != "test" || strings.TrimSpace(e.Name) == "" {
			continue // legacy job / invalid entries are dropped
		}
		index[e.ID()] = len(out)
		out = append(out, e)
	}
	for id, a := range byID {
		if i, ok := index[id]; ok {
			if a.totalFlip > out[i].Flips {
				out[i].Flips = a.totalFlip
			}
			out[i].LastSeen = a.entry.LastSeen.Format(time.RFC3339)
			continue
		}
		if a.maxFlips < minFlips {
			continue
		}
		out = append(out, QuarantineEntry{
			Name:      a.entry.Name,
			Package:   a.entry.Package,
			Kind:      "test",
			Flips:     a.totalFlip,
			FirstSeen: a.entry.FirstSeen.Format(time.RFC3339),
			LastSeen:  a.entry.LastSeen.Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// IsQuarantined reports whether a test result matches a
// quarantine entry. Matching is exact on package+name: a
// package-less entry matches only package-less tests (a
// same-named test in a package is a different test).
func IsQuarantined(entries []QuarantineEntry, tr TestResult) bool {
	for _, e := range entries {
		if e.Kind != "test" {
			continue
		}
		if e.Name == tr.Name && e.Package == tr.Package {
			return true
		}
	}
	return false
}

// EvaluateQuarantine splits failing tests into quarantined and
// other failures. See EvaluateQuarantineEvidence; marker
// entries in tests count as incomplete evidence here too.
func EvaluateQuarantine(tests []TestResult, entries []QuarantineEntry) (onlyQuarantined bool, quarantinedFails, otherFails []TestResult) {
	return EvaluateQuarantineEvidence(EvidenceFromTests(tests), entries)
}

// EvaluateQuarantineEvidence is the quarantine gate:
// onlyQuarantined is true only when there is at least one
// failing test, every failing test is quarantined, AND the
// evidence is complete (no incomplete markers — a build
// failure or panic hiding real failures must never be excused
// because the visible failures happened to be quarantined).
func EvaluateQuarantineEvidence(ev TestEvidence, entries []QuarantineEntry) (onlyQuarantined bool, quarantinedFails, otherFails []TestResult) {
	for _, tr := range ev.Tests {
		if tr.IsMarker() || tr.Status != StatusFail {
			continue
		}
		if IsQuarantined(entries, tr) {
			quarantinedFails = append(quarantinedFails, tr)
		} else {
			otherFails = append(otherFails, tr)
		}
	}
	only := ev.Complete() && len(quarantinedFails) > 0 && len(otherFails) == 0
	return only, quarantinedFails, otherFails
}

// StablePassingCandidates returns quarantine entries whose
// test looks fixed: within one group identity it passed its
// last minPasses appearances (clean passes — a fail-then-pass
// rerun is not stable), it failed earlier in that group, and
// it still appears at least 3 times within the last 20 fresh
// runs of its job. A test not seen recently is never a
// candidate: absence of failures is not evidence of a fix.
func StablePassingCandidates(records []RunRecord, entries []QuarantineEntry, minPasses int) []QuarantineEntry {
	if minPasses <= 0 {
		minPasses = 3
	}
	sorted := append([]RunRecord{}, records...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Timestamp.Before(sorted[j].Timestamp)
	})
	// Fresh, groupable records per job, chronological.
	byJob := map[string][]RunRecord{}
	for _, r := range sorted {
		if r.Cached || r.FingerprintHash == "" || r.GitCommit == "" {
			continue
		}
		byJob[r.Job] = append(byJob[r.Job], r)
	}
	type appearance struct {
		g     groupKey
		pass  bool
		recIx int // index within the job's record list
	}
	var out []QuarantineEntry
	for _, e := range entries {
		if e.Kind != "test" {
			continue
		}
		candidate := false
		for _, recs := range byJob {
			var apps []appearance
			for ix, r := range recs {
				if r.HasIncompleteEvidence() {
					continue
				}
				for _, tr := range r.Tests {
					if tr.IsMarker() || tr.Cached || tr.Status == StatusSkip {
						continue
					}
					if tr.Name == e.Name && tr.Package == e.Package {
						apps = append(apps, appearance{
							g:     groupKeyOf(r),
							pass:  tr.Status == StatusPass && !tr.Flaky,
							recIx: ix,
						})
					}
				}
			}
			if len(apps) == 0 {
				continue
			}
			// Recent: at least 3 appearances within the job's
			// last 20 fresh runs.
			recentFrom := len(recs) - 20
			if recentFrom < 0 {
				recentFrom = 0
			}
			recent := 0
			for _, a := range apps {
				if a.recIx >= recentFrom {
					recent++
				}
			}
			if recent < 3 {
				continue
			}
			// Scope to the group of the latest appearance.
			latestGroup := apps[len(apps)-1].g
			var groupApps []appearance
			for _, a := range apps {
				if a.g == latestGroup {
					groupApps = append(groupApps, a)
				}
			}
			if len(groupApps) < minPasses {
				continue
			}
			stable := true
			for _, a := range groupApps[len(groupApps)-minPasses:] {
				if !a.pass {
					stable = false
					break
				}
			}
			everFailed := false
			for _, a := range groupApps[:len(groupApps)-minPasses] {
				if !a.pass {
					everFailed = true
					break
				}
			}
			if stable && everFailed {
				candidate = true
				break
			}
		}
		if candidate {
			out = append(out, e)
		}
	}
	return out
}

// FormatFlaky renders the flaky report for the terminal. See
// FormatFlakyDetailed.
func FormatFlaky(detected []FlakyEntry, quarantined []QuarantineEntry, candidates []QuarantineEntry) string {
	return FormatFlakyDetailed(detected, quarantined, candidates, nil)
}

// FormatFlakyDetailed renders the flaky report including
// warnings. Legacy job quarantine entries are noted as
// ignored, never listed as quarantined.
func FormatFlakyDetailed(detected []FlakyEntry, quarantined []QuarantineEntry, candidates []QuarantineEntry, warnings []string) string {
	var b strings.Builder
	if len(detected) == 0 {
		b.WriteString("No flaky tests or jobs detected (same fingerprint + commit + image + command + env + tree, both outcomes).\n")
	} else {
		fmt.Fprintf(&b, "Flaky (passed and failed under the same fingerprint + commit + image + command + env + tree):\n")
		jobDetected := false
		for _, d := range detected {
			extra := ""
			if d.Image != "" {
				extra += ", image " + d.Image
			}
			fmt.Fprintf(&b, "  [%s] %s — %d pass / %d fail, %d flips (fp %s, commit %s%s)\n",
				d.Kind, d.ID(), d.Passes, d.Fails, d.Flips,
				shortStr(d.FingerprintHash, 12), shortStr(d.GitCommit, 12), extra)
			if d.Kind == "job" {
				jobDetected = true
			}
		}
		if jobDetected {
			b.WriteString("  (job-level flakiness is reported for visibility — only tests can be quarantined)\n")
		}
	}
	var testQuarantined []QuarantineEntry
	jobIgnored := 0
	for _, e := range quarantined {
		if e.Kind == "test" {
			testQuarantined = append(testQuarantined, e)
		} else {
			jobIgnored++
		}
	}
	if len(testQuarantined) > 0 {
		fmt.Fprintf(&b, "\nQuarantined (%d):\n", len(testQuarantined))
		for _, e := range testQuarantined {
			fmt.Fprintf(&b, "  [%s] %s — %d flips, first seen %s, last seen %s\n",
				e.Kind, e.ID(), e.Flips, e.FirstSeen, e.LastSeen)
		}
	}
	if jobIgnored > 0 {
		fmt.Fprintf(&b, "\n%d legacy job quarantine entr%s ignored (quarantine applies to tests only).\n",
			jobIgnored, pluralY(jobIgnored))
	}
	if len(candidates) > 0 {
		fmt.Fprintf(&b, "\nStable-passing — candidates to unquarantine:\n")
		for _, e := range candidates {
			fmt.Fprintf(&b, "  %s (passed its recent runs — consider removing from .localci/quarantine.yaml)\n", e.ID())
		}
	}
	for _, w := range warnings {
		fmt.Fprintf(&b, "\nWarning: %s\n", w)
	}
	return b.String()
}

func pluralY(n int) string {
	if n == 1 {
		return "y"
	}
	return "ies"
}

func shortStr(s string, n int) string {
	if n < 0 {
		n = 0
	}
	if len(s) > n {
		return s[:n]
	}
	if s == "" {
		return "(none)"
	}
	return s
}
