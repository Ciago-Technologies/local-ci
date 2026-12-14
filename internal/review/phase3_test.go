package review

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func execLocal(dir string, cmd []string) (string, error) {
	c := exec.Command(cmd[0], cmd[1:]...)
	c.Dir = dir
	out, err := c.CombinedOutput()
	return string(out), err
}

// --- Suggestions ---------------------------------------------------

func TestSuggestionBlocks(t *testing.T) {
	f := Finding{File: "a.go", Line: 3, Severity: SeverityWarning, Category: "logic",
		Title: "off by one", Evidence: "return 1", Suggestion: "\treturn 2",
		State: StateConfirmed, Confidence: 0.9, SuggestionReady: true}
	f.ComputeID()
	gh := InlineBodyFor(f, "github")
	if !strings.Contains(gh, "```suggestion\n\treturn 2\n```") {
		t.Fatalf("github suggestion block missing: %s", gh)
	}
	gl := InlineBodyFor(f, "gitlab")
	if !strings.Contains(gl, "```suggestion:-0+0\n\treturn 2\n```") {
		t.Fatalf("gitlab suggestion block missing: %s", gl)
	}
	// Multi-line: anchored at EndLine, -N+0 counts up.
	f2 := f
	f2.Line, f2.EndLine = 3, 5
	f2.Suggestion = "a\nb\nc"
	gl2 := SuggestionBlock(f2, "gitlab")
	if !strings.HasPrefix(gl2, "```suggestion:-2+0") {
		t.Fatalf("gitlab multiline suggestion wrong: %s", gl2)
	}
	// Not ready → no suggestion block, fix note shown instead.
	f3 := f
	f3.SuggestionReady = false
	f3.Suggestion = ""
	f3.FixNote = "fix unverified: go vet failed"
	body := InlineBodyFor(f3, "github")
	if strings.Contains(body, "```suggestion") || !strings.Contains(body, "fix unverified") {
		t.Fatalf("downgraded finding should show note, no suggestion: %s", body)
	}
	// Needs-validation findings never carry one-click fixes.
	f4 := f
	f4.State = StateNeedsValidation
	if strings.Contains(InlineBodyFor(f4, "github"), "```suggestion") {
		t.Fatal("needs_validation finding must not carry a suggestion block")
	}
}

func TestSuggestionEvidenceGuard(t *testing.T) {
	content := "package a\n\nfunc A() int {\n\treturn 1\n}\n"
	f := Finding{File: "a.go", Line: 4, Evidence: "return 1", Suggestion: "\treturn 2", State: StateConfirmed}
	if !SuggestionEvidenceOK(f, content) {
		t.Fatal("matching evidence should be suggestion-ready")
	}
	f.Evidence = "return 99"
	if SuggestionEvidenceOK(f, content) {
		t.Fatal("stale evidence must not be suggestion-ready")
	}
}

// --- Walkthrough / diagram ----------------------------------------

func diagramFixture() (ChangeSet, *Index) {
	files := map[string]string{
		"api.go":    "package x\n\nfunc Greet(name string) string {\n\treturn helper(name)\n}\n\nfunc helper(n string) string { return n }\n",
		"caller.go": "package x\n\nfunc Welcome() string {\n\treturn Greet(\"a\")\n}\n",
	}
	cfg := DefaultConfig()
	ix := BuildIndexFromContents(files, cfg)
	fd := FileDiff{Path: "api.go", Content: files["api.go"],
		AddedLines: []AddedLine{{Line: 4, Text: "\treturn helper(name)"}}}
	cs := ChangeSet{Files: []FileDiff{fd}, Tier: TierLite, TotalAdded: 1}
	return cs, ix
}

func TestMermaidDiagram(t *testing.T) {
	cs, ix := diagramFixture()
	d := MermaidDiagram(cs, ix)
	if d == "" {
		t.Fatal("diagram should be generated for a lite change with edges")
	}
	if !strings.HasPrefix(d, "flowchart LR") || !strings.Contains(d, "Greet") || !strings.Contains(d, "-->") {
		t.Fatalf("diagram malformed: %s", d)
	}
	// Trivial tier → skipped.
	cs.Tier = TierTrivial
	if MermaidDiagram(cs, ix) != "" {
		t.Fatal("trivial diffs must skip the diagram")
	}
	// No index → skipped.
	if MermaidDiagram(cs, nil) != "" {
		t.Fatal("no index must skip the diagram")
	}
}

func TestMermaidNodeCap(t *testing.T) {
	var files = map[string]string{}
	var b strings.Builder
	b.WriteString("package x\n\n")
	for i := 0; i < 30; i++ {
		b.WriteString(fmt.Sprintf("func F%d() int { return G() }\n", i))
	}
	b.WriteString("func G() int { return 1 }\n")
	files["big.go"] = b.String()
	ix := BuildIndexFromContents(files, DefaultConfig())
	fd := FileDiff{Path: "big.go", Content: files["big.go"]}
	for i := 0; i < 30; i++ {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: 3 + i, Text: ""})
	}
	cs := ChangeSet{Files: []FileDiff{fd}, Tier: TierFull, TotalAdded: 30}
	d := MermaidDiagram(cs, ix)
	nodes := strings.Count(d, "[\"")
	if nodes > maxDiagramNodes {
		t.Fatalf("diagram has %d nodes, cap is %d", nodes, maxDiagramNodes)
	}
	if nodes == 0 {
		t.Fatal("diagram should have nodes")
	}
}

func TestWalkthroughBodyPhase3(t *testing.T) {
	res := Result{
		Summary: "1 critical, 0 warning", Tier: TierFull, EffortMinutes: 42,
		ReviewState: "REQUEST_CHANGES",
		ChangeSummary: []FileSummary{
			{Path: "api.go", Added: 3, Removed: 1, Symbols: []string{"Greet"}, Summary: "changed greeting"},
		},
		Diagram:   "flowchart LR\n    n_a --> n_b\n",
		Attention: []string{"api.go"},
		Checks: []CheckResult{
			{Name: CheckChangelog, Status: CheckFail, Detail: "CHANGELOG.md was not updated", Required: true},
			{Name: CheckTODO, Status: CheckPass},
		},
		Findings: []Finding{
			{File: "api.go", Line: 4, Severity: SeverityCritical, Category: "logic", Title: "boom", State: StateConfirmed, SuggestionReady: true, Suggestion: "x"},
		},
	}
	body := WalkthroughBodyLinked(res, PRState{HeadSHA: "abc"}, "https://github.com/o/r/blob/abc")
	for _, want := range []string{
		"Changes requested", "~42 min", "### Changes", "changed greeting",
		"```mermaid", "Files needing attention", "Pre-merge checks",
		"changelog (required)", "❌ fail", "#### critical (1)",
		"[api.go](https://github.com/o/r/blob/abc/api.go#L4)", "@localci review", "localci-state",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("walkthrough missing %q:\n%s", want, body)
		}
	}
}

// --- Pre-merge checks ----------------------------------------------

func checksFixture(t *testing.T) (Config, ChangeSet, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte("# Changelog\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Checks.TitleRegex = `^(feat|fix): .+`
	cs := ChangeSet{
		Tier: TierLite,
		Files: []FileDiff{
			{Path: "api.go", Content: "package x\n", AddedLines: []AddedLine{
				{Line: 3, Text: "// TODO: handle this later"},
				{Line: 4, Text: "func Greet() {}"},
			}},
		},
		Skipped: []string{"logo.png (binary file)"},
	}
	return cfg, cs, dir
}

func checkByName(checks []CheckResult, name string) CheckResult {
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	return CheckResult{Name: name, Status: "missing"}
}

func TestPreMergeChecks(t *testing.T) {
	cfg, cs, dir := checksFixture(t)
	meta := PRMeta{Title: "random title", Body: "", Author: "anuj"}
	checks := RunChecks(cfg, cs, meta, nil, nil, dir)
	if got := checkByName(checks, CheckTitle); got.Status != CheckFail || !got.Required {
		t.Fatalf("title check: %+v", got)
	}
	if got := checkByName(checks, CheckDescription); got.Status != CheckFail {
		t.Fatalf("description check: %+v", got)
	}
	if got := checkByName(checks, CheckChangelog); got.Status != CheckFail {
		t.Fatalf("changelog check: %+v", got)
	}
	if got := checkByName(checks, CheckTODO); got.Status != CheckFail || !strings.Contains(got.Detail, "api.go:3") {
		t.Fatalf("todo check: %+v", got)
	}
	if got := checkByName(checks, CheckBinary); got.Status != CheckFail || got.Required {
		t.Fatalf("binary check should fail but not be required by default: %+v", got)
	}
	if got := checkByName(checks, CheckTests); got.Status != CheckSkip {
		t.Fatalf("tests check without index should skip: %+v", got)
	}
	if !RequiredCheckFailed(checks) {
		t.Fatal("required checks failed but RequiredCheckFailed is false")
	}
	// Clean PR passes.
	cs.Files[0].AddedLines = []AddedLine{{Line: 4, Text: "func Greet() {}"}}
	cs.Files = append(cs.Files, FileDiff{Path: "CHANGELOG.md", AddedLines: []AddedLine{{Line: 2, Text: "- entry"}}})
	cs.Skipped = nil
	meta = PRMeta{Title: "feat: greeting", Body: "Adds greeting.", Author: "anuj"}
	checks = RunChecks(cfg, cs, meta, nil, nil, dir)
	for _, name := range []string{CheckTitle, CheckDescription, CheckChangelog, CheckTODO, CheckBinary} {
		if got := checkByName(checks, name); got.Status != CheckPass {
			t.Fatalf("clean %s check: %+v", name, got)
		}
	}
	// Local mode: title/description skip.
	checks = RunChecks(cfg, cs, PRMeta{}, nil, nil, dir)
	if got := checkByName(checks, CheckTitle); got.Status != CheckSkip {
		t.Fatalf("local title check should skip: %+v", got)
	}
}

func TestReviewStateDecision(t *testing.T) {
	cfg := DefaultConfig()
	crit := Result{Findings: []Finding{{Severity: SeverityCritical, State: StateConfirmed}}}
	if got := DecideReviewState(crit, cfg); got != "REQUEST_CHANGES" {
		t.Fatalf("critical should request changes, got %s", got)
	}
	warn := Result{Findings: []Finding{{Severity: SeverityWarning, State: StateConfirmed}}}
	if got := DecideReviewState(warn, cfg); got != "COMMENT" {
		t.Fatalf("warning under critical threshold should comment, got %s", got)
	}
	cfg.RequestChangesOn = "warning"
	if got := DecideReviewState(warn, cfg); got != "REQUEST_CHANGES" {
		t.Fatalf("warning threshold should request changes, got %s", got)
	}
	cfg.RequestChangesOn = "never"
	if got := DecideReviewState(crit, cfg); got != "COMMENT" {
		t.Fatalf("never should never request changes, got %s", got)
	}
	// Required check failure gates.
	cfg = DefaultConfig()
	failed := Result{Checks: []CheckResult{{Name: CheckTODO, Status: CheckFail, Required: true}}}
	if got := DecideReviewState(failed, cfg); got != "REQUEST_CHANGES" {
		t.Fatalf("required check failure should request changes, got %s", got)
	}
	// Approve only with explicit opt-in.
	clean := Result{}
	if got := DecideReviewState(clean, cfg); got != "COMMENT" {
		t.Fatalf("clean without opt-in must not approve, got %s", got)
	}
	cfg.ApproveWhenClean = true
	if got := DecideReviewState(clean, cfg); got != "APPROVE" {
		t.Fatalf("clean with opt-in should approve, got %s", got)
	}
	clean.Checks = []CheckResult{{Name: CheckBinary, Status: CheckFail}}
	if got := DecideReviewState(clean, cfg); got != "COMMENT" {
		t.Fatalf("failed check must block approve, got %s", got)
	}
}

// --- Fix verification ----------------------------------------------

func fixFixture(t *testing.T, suggestion string) (string, Result) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/fix\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	content := "package fix\n\nfunc Add(a, b int) int {\n\treturn a - b\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "add.go"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	test := "package fix\n\nimport \"testing\"\n\nfunc TestAdd(t *testing.T) {\n\tif Add(2, 3) != 5 {\n\t\tt.Fatal(\"want 5\")\n\t}\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "add_test.go"), []byte(test), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Finding{File: "add.go", Line: 4, Severity: SeverityWarning, Category: "logic",
		Title: "wrong operator", Evidence: "return a - b", Suggestion: suggestion,
		State: StateConfirmed, Confidence: 0.9, SuggestionReady: true}
	f.ComputeID()
	return dir, Result{Findings: []Finding{f}}
}

func TestFixVerificationVerified(t *testing.T) {
	dir, res := fixFixture(t, "\treturn a + b")
	// Fake container runner: actually runs go test locally in
	// the temp copy (stands in for the container).
	runner := func(ctx context.Context, d string, cmd []string) (int, string, error) {
		out, code := runLocalCmd(d, cmd)
		return code, out, nil
	}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{Runner: runner})
	f := res.Findings[0]
	if !f.FixVerified || f.Suggestion == "" || !f.SuggestionReady {
		t.Fatalf("good fix should verify: %+v", f)
	}
	if !strings.Contains(f.FixNote, "build+tests") {
		t.Fatalf("fix note: %q", f.FixNote)
	}
	// Cache: second run reuses the outcome even with a runner
	// that would now fail.
	res2 := Result{Findings: []Finding{f}}
	res2.Findings[0].FixVerified = false
	VerifyFixes(context.Background(), dir, nil, &res2, FixVerifyOptions{Runner: func(ctx context.Context, d string, cmd []string) (int, string, error) {
		return 1, "boom", nil
	}})
	if !res2.Findings[0].FixVerified {
		t.Fatal("cached verification outcome not reused")
	}
}

func TestFixVerificationDowngrade(t *testing.T) {
	// Fix that parses but breaks the test.
	dir, res := fixFixture(t, "\treturn a * b")
	runner := func(ctx context.Context, d string, cmd []string) (int, string, error) {
		out, code := runLocalCmd(d, cmd)
		return code, out, nil
	}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{Runner: runner})
	f := res.Findings[0]
	if f.FixVerified || f.Suggestion != "" || f.SuggestionReady {
		t.Fatalf("failing fix must be downgraded: %+v", f)
	}
	if !strings.Contains(f.FixNote, "fix unverified") {
		t.Fatalf("fix note should explain downgrade: %q", f.FixNote)
	}
	// Fix that does not parse.
	dir2, res2 := fixFixture(t, "\treturn a +")
	VerifyFixes(context.Background(), dir2, nil, &res2, FixVerifyOptions{Runner: runner})
	if res2.Findings[0].Suggestion != "" || !strings.Contains(res2.Findings[0].FixNote, "does not parse") {
		t.Fatalf("unparseable fix must be downgraded: %+v", res2.Findings[0])
	}
	// Runner unavailable → suggestion kept, marked unverified.
	dir3, res3 := fixFixture(t, "\treturn a + b")
	VerifyFixes(context.Background(), dir3, nil, &res3, FixVerifyOptions{Runner: func(ctx context.Context, d string, cmd []string) (int, string, error) {
		return 2, "", fmt.Errorf("docker is required")
	}})
	f3 := res3.Findings[0]
	if f3.Suggestion == "" || f3.FixVerified || !strings.Contains(f3.FixNote, "unavailable") {
		t.Fatalf("unavailable verification must keep suggestion unverified: %+v", f3)
	}
}

func runLocalCmd(dir string, cmd []string) (string, int) {
	out, err := execLocal(dir, cmd)
	if err != nil {
		if ee, ok := err.(interface{ ExitCode() int }); ok {
			return out, ee.ExitCode()
		}
		return out, 1
	}
	return out, 0
}

// --- Commands -------------------------------------------------------

func TestCommandParsing(t *testing.T) {
	c := PRComment{ID: "gh:1", Author: "anuj", Body: "please\n@localci explain abc123def456\n@localci dismiss abc123def456 false positive here\n@localci review\n@localci fix abc123def456\n@localci explain\n"}
	cmds := ParseCommands(c)
	if len(cmds) != 4 {
		t.Fatalf("want 4 commands (id-less explain dropped), got %d: %+v", len(cmds), cmds)
	}
	if cmds[0].Kind != CmdExplain || cmds[0].FindingID != "abc123def456" {
		t.Fatalf("explain parse: %+v", cmds[0])
	}
	if cmds[1].Kind != CmdDismiss || cmds[1].Note != "false positive here" {
		t.Fatalf("dismiss parse: %+v", cmds[1])
	}
	if cmds[2].Kind != CmdReview {
		t.Fatalf("review parse: %+v", cmds[2])
	}
	// LocalCI's own comments never parse.
	own := PRComment{ID: "gh:2", Author: "bot", Body: WalkthroughMarker + "\n@localci review"}
	if ParseCommands(own) != nil {
		t.Fatal("own walkthrough must not parse as commands")
	}
	// Author filter + processed idempotency.
	comments := []PRComment{
		{ID: "gh:1", Author: "anuj", Body: "@localci review"},
		{ID: "gh:2", Author: "mallory", Body: "@localci review"},
		{ID: "gh:3", Author: "anuj", Body: "@localci review"},
	}
	got := NewCommands(comments, "anuj", []string{"gh:3"})
	if len(got) != 1 || got[0].Comment.ID != "gh:1" {
		t.Fatalf("author/processed filtering wrong: %+v", got)
	}
}

func TestCommandFlowGitHub(t *testing.T) {
	var replies, suggestionPosts int
	var reviewEvent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls/5"):
			_ = json.NewEncoder(w).Encode(map[string]any{"title": "feat: x", "body": "desc", "user": map[string]any{"login": "anuj"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/issues/5/comments"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 10, "body": "@localci explain abc123def456", "user": map[string]any{"login": "anuj"}},
				{"id": 11, "body": "@localci review", "user": map[string]any{"login": "mallory"}},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/pulls/5/comments"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 20, "body": "@localci fix abc123def456", "user": map[string]any{"login": "anuj"}},
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/pulls/5/comments/20/replies"):
			replies++
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 21})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pulls/5/comments"):
			suggestionPosts++
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 22})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/issues/5/comments"):
			replies++
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 23})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/reviews"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			reviewEvent, _ = body["event"].(string)
			w.WriteHeader(200)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	poster := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "t"}, Client: srv.Client()}
	ctx := context.Background()
	meta, err := poster.FetchPRMeta(ctx)
	if err != nil || meta.Author != "anuj" || meta.Title != "feat: x" {
		t.Fatalf("meta: %+v err=%v", meta, err)
	}
	comments, err := poster.FetchComments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cmds := NewCommands(comments, meta.Author, nil)
	if len(cmds) != 2 {
		t.Fatalf("want 2 author commands (mallory ignored), got %+v", cmds)
	}
	f := Finding{ID: "abc123def456", File: "a.go", Line: 3, Severity: SeverityCritical, Category: "sql-injection",
		Title: "sqli", Evidence: "q := fmt.Sprintf(...)", State: StateConfirmed, Confidence: 0.9,
		Suggestion: "\tq := \"SELECT ?\"", SuggestionReady: true}
	for _, cmd := range cmds {
		switch cmd.Kind {
		case CmdExplain:
			if err := poster.PostReply(ctx, cmd, ExplainFinding(f, "package a\n\nfunc A() {}\n")); err != nil {
				t.Fatal(err)
			}
		case CmdFix:
			if err := poster.PostSuggestionComment(ctx, f, "sha1"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if replies != 1 || suggestionPosts != 1 {
		t.Fatalf("replies=%d suggestionPosts=%d", replies, suggestionPosts)
	}
	// Review state: critical finding → REQUEST_CHANGES event.
	res := Result{Findings: []Finding{f}, Summary: "1 critical", HeadSHA: "sha1", ReviewState: "REQUEST_CHANGES"}
	if _, err := poster.Post(ctx, res, PRState{}, ""); err != nil {
		t.Fatal(err)
	}
	if reviewEvent != "REQUEST_CHANGES" {
		t.Fatalf("review event = %q, want REQUEST_CHANGES", reviewEvent)
	}
}

func TestCommandFlowGitLab(t *testing.T) {
	var resolved, replies int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/merge_requests/2"):
			_ = json.NewEncoder(w).Encode(map[string]any{"title": "feat: x", "description": "d", "author": map[string]any{"username": "anuj"}})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/notes") && !strings.Contains(r.URL.Path, "/discussions"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 30, "body": "@localci dismiss abc123def456 not a bug", "system": false, "author": map[string]any{"username": "anuj"}},
			})
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/discussions"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": "disc1", "notes": []map[string]any{{"id": 30}}},
			})
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/discussions/disc1/notes"):
			replies++
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 31})
		case r.Method == http.MethodPut && strings.Contains(r.URL.Path, "/discussions/disc1"):
			resolved++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "disc1"})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	poster := &PRPoster{Target: PRTarget{Platform: "gitlab", Project: "42", IID: 2, APIBase: srv.URL, Token: "t"}, Client: srv.Client()}
	ctx := context.Background()
	meta, err := poster.FetchPRMeta(ctx)
	if err != nil || meta.Author != "anuj" {
		t.Fatalf("meta: %+v err=%v", meta, err)
	}
	comments, err := poster.FetchComments(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cmds := NewCommands(comments, meta.Author, nil)
	if len(cmds) != 1 || cmds[0].Kind != CmdDismiss || cmds[0].Comment.DiscussionID != "disc1" {
		t.Fatalf("commands: %+v", cmds)
	}
	ok, err := poster.ResolveThread(ctx, cmds[0])
	if err != nil || !ok || resolved != 1 {
		t.Fatalf("resolve: ok=%v resolved=%d err=%v", ok, resolved, err)
	}
	if err := poster.PostReply(ctx, cmds[0], "Dismissed."); err != nil || replies != 1 {
		t.Fatalf("reply: replies=%d err=%v", replies, err)
	}
}

// --- Pipeline integration -------------------------------------------

func TestPipelinePhase3Outputs(t *testing.T) {
	content := "package page\n\nfunc Page(items []string, page, size int) []string {\n\tstart := page * size\n\tend := start + size\n\tif end > len(items) {\n\t\tend = len(items) - 1\n\t}\n\treturn items[start:end]\n}\n"
	fd := FileDiff{Path: "page.go", Content: content}
	for i, l := range strings.Split(strings.TrimSuffix(content, "\n"), "\n") {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: i + 1, Text: l})
	}
	cs := ChangeSet{Files: []FileDiff{fd}, Tier: TierLite, TotalAdded: len(fd.AddedLines)}
	pipe := &Pipeline{
		Cfg: DefaultConfig(),
		Provider: fakeProvider{spec: EvalProviderSpec{
			Findings: []Finding{
				{File: "page.go", Line: 7, Severity: SeverityWarning, Confidence: 0.9, Category: "logic",
					Title: "off by one", Evidence: "end = len(items) - 1", Suggestion: "\t\tend = len(items)"},
			},
		}},
	}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || !res.Findings[0].SuggestionReady {
		t.Fatalf("suggestion should be ready after evidence guard: %+v", res.Findings)
	}
	if len(res.ChangeSummary) != 1 || res.ChangeSummary[0].Path != "page.go" {
		t.Fatalf("change summary: %+v", res.ChangeSummary)
	}
	if res.EffortMinutes <= 0 || len(res.Checks) == 0 || res.ReviewState == "" {
		t.Fatalf("phase3 outputs missing: effort=%d checks=%d state=%q", res.EffortMinutes, len(res.Checks), res.ReviewState)
	}
	term := FormatTerminal(res)
	for _, want := range []string{"Change summary:", "page.go", "Pre-merge checks:", "Review state:"} {
		if !strings.Contains(term, want) {
			t.Fatalf("terminal output missing %q:\n%s", want, term)
		}
	}
	// Dismissed IDs suppress like learnings.
	pipe.DismissedIDs = map[string]bool{res.Findings[0].ID: true}
	res2, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Findings) != 0 || res2.Suppressed != 1 {
		t.Fatalf("dismissed finding not suppressed: %+v", res2)
	}
}
