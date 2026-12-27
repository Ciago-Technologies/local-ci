package hermetic

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// LooksLikeGoTestJSON reports whether a command is `go test
// -json`, so its output can be parsed for per-test results.
// Detection is token-based: the argv (or, for scripts, a shell
// command segment) must contain adjacent `go` `test` tokens
// followed by a `-json` flag token. `-json=false` disables JSON
// output and is rejected; a `-json` substring inside another
// word (e.g. `-jsonfile`) does not count.
func LooksLikeGoTestJSON(command []string, script bool) bool {
	var segments [][]string
	if script {
		if len(command) == 0 {
			return false
		}
		segments = shellSegments(command[0])
	} else {
		segments = [][]string{command}
	}
	for _, seg := range segments {
		if segmentIsGoTestJSON(seg) {
			return true
		}
	}
	return false
}

// shellSegments splits a shell script into command segments on
// ; & | and newlines, then into whitespace tokens. Quotes are
// not honoured — this is detection, not execution.
func shellSegments(script string) [][]string {
	var segments [][]string
	for _, part := range strings.FieldsFunc(script, func(r rune) bool {
		return r == ';' || r == '&' || r == '|' || r == '\n'
	}) {
		if toks := strings.Fields(part); len(toks) > 0 {
			segments = append(segments, toks)
		}
	}
	return segments
}

func segmentIsGoTestJSON(tokens []string) bool {
	for i := 0; i+1 < len(tokens); i++ {
		if baseToken(tokens[i]) != "go" || tokens[i+1] != "test" {
			continue
		}
		jsonOn := false
		for _, tok := range tokens[i+2:] {
			switch {
			case tok == "-json" || tok == "--json" || tok == "-json=true" || tok == "--json=true":
				jsonOn = true
			case tok == "-json=false" || tok == "--json=false":
				return false // explicitly disabled wins
			case tok == "-args":
				return jsonOn // flags after -args go to the test binary
			}
		}
		return jsonOn
	}
	return false
}

// baseToken strips a directory prefix and quotes from a token,
// so "/usr/local/go/bin/go" still reads as "go".
func baseToken(tok string) string {
	tok = strings.Trim(tok, `"'`)
	if i := strings.LastIndexByte(tok, '/'); i >= 0 {
		tok = tok[i+1:]
	}
	return tok
}

type goTestEvent struct {
	Action  string  `json:"Action"`
	Package string  `json:"Package"`
	Test    string  `json:"Test"`
	Elapsed float64 `json:"Elapsed"`
	Output  string  `json:"Output"`
}

// maxTestLineBytes bounds one line of test output. A longer
// line marks the evidence incomplete rather than being silently
// truncated or dropped.
const maxTestLineBytes = 16 * 1024 * 1024

// readLineCapped reads one \n-terminated line from r. Lines
// longer than capBytes are consumed fully but returned with
// oversized=true and only their first capBytes retained, so a
// pathological line cannot exhaust memory. err is io.EOF when
// the stream ends (with any final partial line returned first).
func readLineCapped(r *bufio.Reader, capBytes int) (line []byte, oversized bool, err error) {
	for {
		chunk, rerr := r.ReadSlice('\n')
		if len(line)+len(chunk) > capBytes {
			oversized = true
			if keep := capBytes - len(line); keep > 0 {
				line = append(line, chunk[:keep]...)
			}
		} else {
			line = append(line, chunk...)
		}
		switch rerr {
		case nil:
			return line, oversized, nil
		case bufio.ErrBufferFull:
			continue
		default:
			return line, oversized, rerr
		}
	}
}

// ParseGoTestJSON extracts per-test results from `go test -json`
// output. It returns only real test outcomes; use
// ParseGoTestJSONEvidence when completeness matters (quarantine
// decisions must).
func ParseGoTestJSON(r io.Reader) []TestResult {
	ev := ParseGoTestJSONEvidence(r)
	var out []TestResult
	for _, tr := range ev.Tests {
		if !tr.IsMarker() {
			out = append(out, tr)
		}
	}
	return out
}

// ParseGoTestJSONEvidence parses `go test -json` output into
// test evidence with completeness tracking:
//
//   - a test with mixed iterations (-count, retries) fails if
//     any iteration failed (any-fail wins) and is marked Flaky
//     when it also passed an iteration;
//   - tests from "(cached)" packages are marked Cached;
//   - package-level failures with no failing test (build
//     failures, vet failures, panics), tests that started but
//     never reached a terminal action, oversized lines and
//     read errors all produce incomplete markers — evidence
//     with a marker can never excuse a run via quarantine.
func ParseGoTestJSONEvidence(r io.Reader) TestEvidence {
	type testState struct {
		result    TestResult
		sawPass   bool
		sawFail   bool
		sawSkip   bool
		terminal  bool // any terminal action (incl. bench)
		duration  int64
		started   bool
		benchOnly bool
	}
	type pkgState struct {
		cached      bool
		buildFailed bool
		terminal    string // package-level pass/fail/skip
		sawFailTest bool
		panicked    bool
		hasTests    bool
	}
	var order []string
	tests := map[string]*testState{}
	pkgs := map[string]*pkgState{}
	var pkgOrder []string
	pkgOf := func(name string) *pkgState {
		p, ok := pkgs[name]
		if !ok {
			p = &pkgState{}
			pkgs[name] = p
			pkgOrder = append(pkgOrder, name)
		}
		return p
	}
	var incomplete []string
	addIncomplete := func(reason string) {
		incomplete = append(incomplete, reason)
	}

	br := bufio.NewReaderSize(r, 64*1024)
	for {
		raw, oversized, err := readLineCapped(br, maxTestLineBytes)
		if oversized {
			addIncomplete(fmt.Sprintf("oversized line (>%d bytes) in go test output — evidence may be truncated", maxTestLineBytes))
		}
		line := strings.TrimSpace(string(raw))
		if strings.HasPrefix(line, "{") {
			var ev goTestEvent
			if jerr := json.Unmarshal([]byte(line), &ev); jerr != nil {
				addIncomplete("unparsable JSON line in go test output")
			} else {
				p := pkgOf(ev.Package)
				switch ev.Action {
				case "build-fail":
					p.buildFailed = true
				case "output":
					if strings.Contains(ev.Output, "(cached)") {
						p.cached = true
					}
					if strings.Contains(ev.Output, "panic:") {
						p.panicked = true
					}
				}
				if ev.Test == "" {
					switch ev.Action {
					case "pass", "fail", "skip":
						p.terminal = ev.Action
					}
				} else {
					p.hasTests = true
					id := ev.Package + "\x00" + ev.Test
					st, ok := tests[id]
					if !ok {
						st = &testState{result: TestResult{Name: ev.Test, Package: ev.Package}}
						tests[id] = st
						order = append(order, id)
					}
					switch ev.Action {
					case "run":
						st.started = true
					case "pass":
						st.sawPass, st.terminal = true, true
						st.duration += int64(ev.Elapsed * 1000)
					case "fail":
						st.sawFail, st.terminal = true, true
						st.duration += int64(ev.Elapsed * 1000)
						p.sawFailTest = true
					case "skip":
						st.sawSkip, st.terminal = true, true
					case "bench":
						st.terminal = true
						if !st.sawPass && !st.sawFail && !st.sawSkip {
							st.benchOnly = true
						}
					}
				}
			}
		}
		if err != nil {
			if err != io.EOF {
				addIncomplete(fmt.Sprintf("reading go test output failed: %v", err))
			}
			break
		}
	}

	ev := TestEvidence{}
	for _, id := range order {
		st := tests[id]
		if st.benchOnly && !st.sawPass && !st.sawFail && !st.sawSkip {
			continue // benchmarks are not test outcomes
		}
		if !st.terminal {
			// Started (or only ever seen) without a terminal
			// action: the test binary died mid-test.
			addIncomplete(fmt.Sprintf("test %s started but never finished (test binary died?)", st.result.ID()))
			continue
		}
		switch {
		case st.sawFail:
			st.result.Status = StatusFail
			st.result.Flaky = st.sawPass
		case st.sawPass:
			st.result.Status = StatusPass
		default:
			st.result.Status = StatusSkip
		}
		st.result.DurationMS = st.duration
		if p := pkgs[st.result.Package]; p != nil && p.cached {
			st.result.Cached = true
		}
		ev.Tests = append(ev.Tests, st.result)
	}
	for _, name := range pkgOrder {
		p := pkgs[name]
		label := name
		if label == "" {
			label = "(unknown package)"
		}
		switch {
		case p.buildFailed:
			addIncomplete(fmt.Sprintf("package %s failed to build (build/vet failure) — its tests did not run", label))
		case p.panicked:
			addIncomplete(fmt.Sprintf("package %s panicked — test evidence is partial", label))
		case p.terminal == "fail" && !p.sawFailTest:
			addIncomplete(fmt.Sprintf("package %s failed with no failing test recorded (build failure, panic, or timeout)", label))
		case p.terminal == "" && !p.cached:
			// A package that produced test events but no
			// terminal action never finished. Cached packages
			// always emit a terminal pass, so they are covered
			// above.
			if p.hasTests {
				addIncomplete(fmt.Sprintf("package %s never reported a final result — test run was cut short", label))
			}
		}
	}
	ev.Incomplete = incomplete
	for _, reason := range incomplete {
		ev.Tests = append(ev.Tests, TestResult{
			Name: "(incomplete)", Status: StatusIncomplete,
			Incomplete: true, IncompleteReason: reason,
		})
	}
	return ev
}

// JUnit XML structures (the subset test runners emit). Counts
// and times are kept as strings and parsed leniently: one bad
// attribute must not void the whole file.
type junitTestSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Tests   string       `xml:"tests,attr"`
	Suites  []junitSuite `xml:"testsuite"`
}
type junitSuite struct {
	XMLName  xml.Name     `xml:"testsuite"`
	Name     string       `xml:"name,attr"`
	Tests    string       `xml:"tests,attr"`
	Failures string       `xml:"failures,attr"`
	Errors   string       `xml:"errors,attr"`
	Skipped  string       `xml:"skipped,attr"`
	Cases    []junitCase  `xml:"testcase"`
	Error    *junitDetail `xml:"error"`
	Failure  *junitDetail `xml:"failure"`
	Suites   []junitSuite `xml:"testsuite"`
}
type junitCase struct {
	Name         string       `xml:"name,attr"`
	Classname    string       `xml:"classname,attr"`
	Time         string       `xml:"time,attr"`
	Failure      *junitDetail `xml:"failure"`
	Error        *junitDetail `xml:"error"`
	Skipped      *junitDetail `xml:"skipped"`
	FlakyFailure *junitDetail `xml:"flakyFailure"`
	FlakyError   *junitDetail `xml:"flakyError"`
}
type junitDetail struct{}

// ParseJUnitFile extracts per-test results from a JUnit XML file
// (pytest, jest-junit, surefire, …).
func ParseJUnitFile(path string) ([]TestResult, error) {
	ev, err := ParseJUnitFileEvidence(path)
	if err != nil {
		return nil, err
	}
	var out []TestResult
	for _, tr := range ev.Tests {
		if !tr.IsMarker() {
			out = append(out, tr)
		}
	}
	return out, nil
}

// ParseJUnitFileEvidence is ParseJUnitFile with completeness
// tracking.
func ParseJUnitFileEvidence(path string) (TestEvidence, error) {
	f, err := os.Open(path)
	if err != nil {
		return TestEvidence{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxJUnitBytes+1))
	if err != nil {
		return TestEvidence{}, err
	}
	if err == nil && len(data) > maxJUnitBytes {
		return TestEvidence{}, fmt.Errorf("JUnit file %s exceeds %d bytes", path, maxJUnitBytes)
	}
	if err != nil {
		return TestEvidence{}, err
	}
	return ParseJUnitEvidence(data)
}

const maxJUnitBytes = 64 << 20

// ParseJUnit parses JUnit XML bytes into test results.
func ParseJUnit(data []byte) ([]TestResult, error) {
	ev, err := ParseJUnitEvidence(data)
	if err != nil {
		return nil, err
	}
	var out []TestResult
	for _, tr := range ev.Tests {
		if !tr.IsMarker() {
			out = append(out, tr)
		}
	}
	return out, nil
}

// ParseJUnitEvidence parses JUnit XML with completeness
// tracking:
//
//   - an empty <testsuites tests="0"> is valid, complete
//     evidence of zero tests;
//   - a bad per-case time parses as 0, never a file failure;
//   - flakyFailure/flakyError mean fail-then-pass: final
//     outcome pass, marked Flaky (flakiness evidence);
//   - duplicate testcases dedupe any-fail-wins (a later pass
//     must never hide an earlier failure of the same test —
//     that ordering is exactly what a hostile/buggy reporter
//     would use to excuse a failure); a missing
//     classname falls back to the suite name;
//   - a suite-level error/failure with no cases, and any
//     mismatch between declared suite counts
//     (tests/failures/errors/skipped) and the parsed cases,
//     produce incomplete markers.
func ParseJUnitEvidence(data []byte) (TestEvidence, error) {
	var suites []junitSuite
	var rootTests string
	rootDeclared := false
	var root junitTestSuites
	if err := xml.Unmarshal(data, &root); err == nil {
		suites = root.Suites
		rootTests, rootDeclared = root.Tests, root.Tests != ""
	} else {
		var single junitSuite
		if err := xml.Unmarshal(data, &single); err != nil {
			return TestEvidence{}, err
		}
		suites = []junitSuite{single}
	}

	ev := TestEvidence{}
	var incomplete []string
	// Raw (pre-dedupe) counts for declared-count comparison.
	type counts struct{ tests, failures, errors, skipped int }
	var raw []TestResult
	var rawCounts counts

	var walk func(s junitSuite) counts
	walk = func(s junitSuite) counts {
		var c counts
		for _, tc := range s.Cases {
			status := StatusPass
			flaky := false
			switch {
			case tc.Failure != nil:
				status = StatusFail
				c.failures++
			case tc.Error != nil:
				status = StatusFail
				c.errors++
			case tc.Skipped != nil:
				status = StatusSkip
				c.skipped++
			case tc.FlakyFailure != nil || tc.FlakyError != nil:
				status = StatusPass
				flaky = true
			}
			c.tests++
			pkg := tc.Classname
			if pkg == "" {
				pkg = s.Name
			}
			dur := int64(0)
			if f, err := strconv.ParseFloat(strings.TrimSpace(tc.Time), 64); err == nil && f >= 0 {
				dur = int64(f * 1000)
			}
			raw = append(raw, TestResult{
				Name: tc.Name, Package: pkg, Status: status,
				DurationMS: dur, Flaky: flaky,
			})
		}
		for _, sub := range s.Suites {
			sc := walk(sub)
			c.tests += sc.tests
			c.failures += sc.failures
			c.errors += sc.errors
			c.skipped += sc.skipped
		}
		label := s.Name
		if label == "" {
			label = "(unnamed suite)"
		}
		if c.tests == 0 && (s.Error != nil || s.Failure != nil) {
			incomplete = append(incomplete,
				fmt.Sprintf("suite %s reported a suite-level error with no test cases (collection/setup failure)", label))
		}
		check := func(attr, declared string, parsed int) {
			if declared == "" {
				return
			}
			n, err := strconv.Atoi(strings.TrimSpace(declared))
			if err != nil {
				incomplete = append(incomplete,
					fmt.Sprintf("suite %s has an unparsable %s count %q", label, attr, declared))
				return
			}
			if n != parsed {
				incomplete = append(incomplete,
					fmt.Sprintf("suite %s declares %s=%d but %d case(s) were parsed — results are incomplete", label, attr, n, parsed))
			}
		}
		check("tests", s.Tests, c.tests)
		check("failures", s.Failures, c.failures)
		check("errors", s.Errors, c.errors)
		check("skipped", s.Skipped, c.skipped)
		return c
	}
	for _, s := range suites {
		sc := walk(s)
		rawCounts.tests += sc.tests
		rawCounts.failures += sc.failures
		rawCounts.errors += sc.errors
		rawCounts.skipped += sc.skipped
	}
	if rootDeclared {
		if n, err := strconv.Atoi(strings.TrimSpace(rootTests)); err != nil {
			incomplete = append(incomplete, fmt.Sprintf("testsuites has an unparsable tests count %q", rootTests))
		} else if n != rawCounts.tests {
			incomplete = append(incomplete,
				fmt.Sprintf("testsuites declares tests=%d but %d case(s) were parsed — results are incomplete", n, rawCounts.tests))
		}
	}

	// Dedupe duplicate testcases, any-fail-wins: a failure in
	// any duplicate makes the merged result a failure (marked
	// Flaky when another duplicate passed); otherwise a pass
	// wins over a skip.
	byID := map[string]int{}
	for _, tr := range raw {
		id := tr.Package + "\x00" + tr.Name
		if i, ok := byID[id]; ok {
			prev := ev.Tests[i]
			merged := prev
			switch {
			case prev.Status == StatusFail || tr.Status == StatusFail:
				merged.Status = StatusFail
				merged.Flaky = prev.Flaky || tr.Flaky ||
					prev.Status == StatusPass || tr.Status == StatusPass
			case prev.Status == StatusPass || tr.Status == StatusPass:
				merged.Status = StatusPass
				merged.Flaky = prev.Flaky || tr.Flaky
			}
			if tr.DurationMS > merged.DurationMS {
				merged.DurationMS = tr.DurationMS
			}
			ev.Tests[i] = merged
			continue
		}
		byID[id] = len(ev.Tests)
		ev.Tests = append(ev.Tests, tr)
	}
	sort.Strings(incomplete)
	ev.Incomplete = incomplete
	for _, reason := range incomplete {
		ev.Tests = append(ev.Tests, TestResult{
			Name: "(incomplete)", Status: StatusIncomplete,
			Incomplete: true, IncompleteReason: reason,
		})
	}
	return ev, nil
}

// JUnitFreshness guards against stale JUnit results: a file
// left over from a previous run must never be read as this
// run's outcome. PrepareJUnitFile records the pre-run state
// and deletes the file; Check reports whether the post-run
// file is fresh evidence.
type JUnitFreshness struct {
	Path       string
	PreExists  bool
	PreModTime time.Time
	PreSize    int64
	Deleted    bool
}

// PrepareJUnitFile records path's current state and deletes it
// so the run must produce a new file to be believed.
func PrepareJUnitFile(path string) *JUnitFreshness {
	jf := &JUnitFreshness{Path: path}
	if info, err := os.Stat(path); err == nil {
		jf.PreExists = true
		jf.PreModTime = info.ModTime()
		jf.PreSize = info.Size()
		jf.Deleted = os.Remove(path) == nil
	}
	return jf
}

// Check reports whether the JUnit file now holds fresh results
// from the run. A missing file, or a file unchanged since
// before the run (same mtime and size), is not fresh: the
// second return value explains why.
func (jf *JUnitFreshness) Check() (bool, string) {
	info, err := os.Stat(jf.Path)
	if err != nil {
		return false, fmt.Sprintf("JUnit file %s was not produced by this run — no test results recorded", jf.Path)
	}
	if jf.PreExists && !jf.Deleted && info.ModTime().Equal(jf.PreModTime) && info.Size() == jf.PreSize {
		return false, fmt.Sprintf("JUnit file %s is unchanged from before the run (stale results) — ignoring it", jf.Path)
	}
	if jf.PreExists && jf.Deleted && info.ModTime().Equal(jf.PreModTime) && info.Size() == jf.PreSize {
		// Deleted, then recreated with identical mtime+size:
		// indistinguishable from stale, so do not trust it.
		return false, fmt.Sprintf("JUnit file %s has the same mtime and size as before the run — treating it as stale and ignoring it", jf.Path)
	}
	return true, ""
}
