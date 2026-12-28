package review

// Batch B regression tests: review-pipeline correctness fixes.
// Each test inverts an audit repro that asserted the buggy
// behaviour.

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
	"time"
)

func bmkFD(path, content string, added ...int) FileDiff {
	fd := FileDiff{Path: path, Content: content}
	lines := strings.Split(content, "\n")
	for _, ln := range added {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: ln, Text: lines[ln-1]})
	}
	return fd
}

func catsOf(fs []Finding) map[string][]Finding {
	out := map[string][]Finding{}
	for _, f := range fs {
		out[f.Category] = append(out[f.Category], f)
	}
	return out
}

// --- Item 1: incremental carry-forward -------------------------------

func TestIncrementalCarryForward(t *testing.T) {
	// Full PR diff: file A has a critical secret (earlier commit),
	// file B is a clean later commit. The incremental slice (B
	// only) is clean, but findings/state come from the full diff.
	fdA := bmkFD("a.go", "package a\nvar api_key = \"sk-live-1234567890abcdef\"\n", 2)
	fdB := bmkFD("b.go", "package b\nfunc B() int { return 1 }\n", 2)
	full := ChangeSet{Files: []FileDiff{fdA, fdB}, Tier: TierFull, HeadSHA: "head2"}
	pipe := &Pipeline{Cfg: DefaultConfig(), Dir: t.TempDir()}
	res, err := pipe.Run(context.Background(), full)
	if err != nil {
		t.Fatal(err)
	}
	if res.ReviewState != "REQUEST_CHANGES" {
		t.Fatalf("full-diff critical must request changes, got %s (%+v)", res.ReviewState, res.Findings)
	}
	if ExitCode(res, SeverityWarning) != 1 {
		t.Fatal("exit code must come from the full diff")
	}
	// Post with the critical already posted: no new inline
	// comment, but the state stays REQUEST_CHANGES.
	var reviewPosts, reviewComments int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
		case strings.Contains(r.URL.Path, "/pulls/5/comments"):
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/pulls/5/reviews") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/reviews"):
			reviewPosts++
			var body struct {
				Comments []any `json:"comments"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			reviewComments += len(body.Comments)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case strings.Contains(r.URL.Path, "/issues/comments/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	poster := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "t"}, Client: srv.Client()}
	poster.IncrementalLines = map[string]map[int]bool{"b.go": {2: true}}
	prev := PRState{HeadSHA: "head1", ReviewState: "REQUEST_CHANGES"}
	for _, f := range res.Findings {
		prev.Posted = append(prev.Posted, f.ID)
		prev.PostedDetails = append(prev.PostedDetails, recordOf(f, ""))
	}
	st, err := poster.Post(context.Background(), res, prev, "9")
	if err != nil {
		t.Fatal(err)
	}
	if reviewComments != 0 {
		t.Fatalf("already-posted critical re-posted inline (%d comments)", reviewComments)
	}
	if st.ReviewState != "REQUEST_CHANGES" {
		t.Fatalf("state must stay REQUEST_CHANGES, got %s", st.ReviewState)
	}
	if len(st.Posted) == 0 {
		t.Fatal("posted state lost the still-present critical")
	}
}

// --- Item 2: evidence strength ---------------------------------------

func TestEvidenceStrength(t *testing.T) {
	fd := bmkFD("a.go", "package a\nfunc f() { db.Query(q) }\n", 2)
	for _, ev := range []string{"db", "}", "Query", "func f() { db.Query(q) } AND FABRICATED extra code here"} {
		f := Finding{File: "a.go", Line: 2, Evidence: ev}
		if ValidateEvidence(f, &fd) {
			t.Errorf("weak/fabricated evidence %q accepted", ev)
		}
	}
	if !ValidateEvidence(Finding{File: "a.go", Line: 2, Evidence: "db.Query(q)"}, &fd) {
		t.Error("exact evidence rejected")
	}
	// No full content: the diff's added-line text is checked.
	fd2 := FileDiff{Path: "a.go", AddedLines: []AddedLine{{Line: 2, Text: "db.Query(q)"}}}
	if ValidateEvidence(Finding{File: "a.go", Line: 2, Evidence: "totally fabricated evidence"}, &fd2) {
		t.Error("fabricated evidence accepted without content")
	}
	if !ValidateEvidence(Finding{File: "a.go", Line: 2, Evidence: "db.Query(q)"}, &fd2) {
		t.Error("evidence matching added-line text rejected")
	}
	// Line exists but no text anywhere: needs-validation, not accept.
	fd3 := FileDiff{Path: "a.go", AddedLines: []AddedLine{{Line: 2, Text: ""}}}
	v, _, _ := validateFindingDetailed(Finding{File: "a.go", Line: 2, Evidence: "db.Query(q)"},
		map[string]*FileDiff{"a.go": &fd3}, nil, nil)
	if v != evidenceNeedsValidation {
		t.Errorf("no-text line verdict = %v, want needs-validation", v)
	}
}

// --- Item 3: APPROVE gating ------------------------------------------

func TestApproveBlockedByNeedsValidation(t *testing.T) {
	cfg := Config{ApproveWhenClean: true, RequestChangesOn: "critical"}
	res := Result{Findings: []Finding{{Severity: SeverityCritical, State: StateNeedsValidation}}}
	if st := DecideReviewState(res, cfg); st == "APPROVE" {
		t.Fatal("APPROVE over critical needs-validation finding")
	}
	res.Findings[0].Severity = SeverityWarning
	if st := DecideReviewState(res, cfg); st == "APPROVE" {
		t.Fatal("APPROVE over warning needs-validation finding")
	}
	res.Findings[0].Severity = SeverityInfo
	if st := DecideReviewState(res, cfg); st != "APPROVE" {
		t.Fatalf("info needs-validation should not block approve, got %s", st)
	}
}

// --- Item 4: pure removal + binary -----------------------------------

func TestPureRemovalReviewed(t *testing.T) {
	diff := "diff --git a/auth.go b/auth.go\n--- a/auth.go\n+++ b/auth.go\n@@ -1,8 +1,5 @@\n package auth\n \n func Handle(u *User) string {\n-\tif !isAdmin(u) {\n-\t\treturn \"denied\"\n-\t}\n \treturn \"ok\"\n }\n"
	files := ParseUnifiedDiff(diff)
	if len(files) != 1 || len(files[0].RemovedLines) != 3 {
		t.Fatalf("removed lines not retained: %+v", files)
	}
	if files[0].RemovedLines[0].Line != 4 || files[0].RemovedLines[0].NewLineHint != 4 {
		t.Fatalf("removed line numbering: %+v", files[0].RemovedLines[0])
	}
	fd := files[0]
	fd.Content = "package auth\n\nfunc Handle(u *User) string {\n\treturn \"ok\"\n}\n"
	fs := RunRules(ChangeSet{Files: []FileDiff{fd}})
	got := catsOf(fs)["security-removal"]
	if len(got) != 1 || got[0].Severity != SeverityWarning {
		t.Fatalf("auth-check removal not flagged: %v", fs)
	}
	if chunks := ChunkFile(fd, ModelTierMid); len(chunks) == 0 {
		t.Fatal("pure removal produced no model chunk")
	} else if !strings.Contains(chunks[0].Text, "Removed lines") {
		t.Fatalf("removal chunk missing removed text: %q", chunks[0].Text)
	}
	// Binary files: real Binary flag, not deleted.
	bdiff := "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n"
	cs := BuildChangeSetFromFiles(bdiff, map[string]string{}, DefaultConfig())
	if len(cs.DeletedFiles) != 0 || len(cs.BinaryFiles) != 1 {
		t.Fatalf("binary counted wrong: deleted=%v binary=%v", cs.DeletedFiles, cs.BinaryFiles)
	}
}

// --- Item 5: secret coverage -----------------------------------------

func TestSecretFormats(t *testing.T) {
	lines := []string{
		`apiKey := "sk-proj-1234567890abcdef123456"`,
		`"api_key": "ghp_1234567890abcdef1234567890"`,
		`API_KEY=sk-live-1234567890abcdef99`,
		"token := `glpat-1234567890abcdef1234`",
		`h.Set("Authorization", "Bearer abcdef1234567890abcdef")`,
		`jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"`,
		`slack := "xoxb-1234567890-abcdefghijkl"`,
		`gh := "github_pat_11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ"`,
		`api_key = "sk-live-1234567890abcdef" // example usage in docs`,
	}
	for _, line := range lines {
		fd := FileDiff{Path: "x.go", AddedLines: []AddedLine{{Line: 1, Text: line}}}
		found := false
		for _, f := range regexRules(fd) {
			if f.Category == "hardcoded-secret" {
				found = true
				if strings.Contains(f.Evidence, "1234567890abcdef123456") && !strings.Contains(f.Evidence, "***") {
					t.Errorf("secret leaked in evidence: %q", f.Evidence)
				}
			}
		}
		if !found {
			t.Errorf("secret line not flagged: %q", line)
		}
	}
	// Placeholder value suppressed; placeholder word elsewhere is not.
	fd := FileDiff{Path: "x.go", AddedLines: []AddedLine{{Line: 1, Text: `api_key = "example-key-12345678"`}}}
	if fs := regexRules(fd); len(fs) != 0 {
		t.Errorf("placeholder value flagged: %v", fs)
	}
	// Test/fixture paths down-weight to warning.
	fd = FileDiff{Path: "x_test.go", AddedLines: []AddedLine{{Line: 1, Text: `password = "hunter2hunter99"`}}}
	fs := regexRules(fd)
	if len(fs) != 1 || fs[0].Severity != SeverityWarning {
		t.Errorf("test-path secret should be warning: %v", fs)
	}
}

// --- Item 6: PR posting integrity ------------------------------------

func TestFetchStatePagination(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
			return
		}
		page := r.URL.Query().Get("page")
		if page == "1" {
			w.Header().Set("Link", `<next>; rel="next"`)
			var cs []map[string]any
			for i := 0; i < 100; i++ {
				cs = append(cs, map[string]any{"id": i, "body": "filler", "user": map[string]any{"login": "someone"}})
			}
			_ = json.NewEncoder(w).Encode(cs)
			return
		}
		st := PRState{HeadSHA: "abc"}
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"id": 999, "body": WalkthroughMarker + "\n" + stateMarker(st), "user": map[string]any{"login": "bot"}},
		})
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 1, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	_, id, err := p.FetchState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id != "999" {
		t.Fatalf("walkthrough on page 2 not found, id=%q", id)
	}
}

func TestPostIdempotentAfterWalkthroughFailure(t *testing.T) {
	reviewPosts := 0
	patchFails := true
	var markerBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
		case strings.Contains(r.URL.Path, "/pulls/5/comments") && r.Method == http.MethodGet:
			if markerBody == "" {
				_ = json.NewEncoder(w).Encode([]any{})
			} else {
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"id": 50, "body": markerBody, "path": "a.go", "user": map[string]any{"login": "bot"}},
				})
			}
		case strings.Contains(r.URL.Path, "/pulls/5/reviews") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/reviews"):
			reviewPosts++
			var body struct {
				Comments []struct {
					Body string `json:"body"`
				} `json:"comments"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Comments) > 0 {
				markerBody = body.Comments[0].Body
			}
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		case strings.Contains(r.URL.Path, "/issues/comments/"):
			if patchFails {
				w.WriteHeader(500)
				_, _ = w.Write([]byte("boom"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 42})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	f := Finding{File: "a.go", Line: 3, Severity: SeverityWarning, Category: "logic", Title: "t", State: StateConfirmed, Confidence: 0.9, Evidence: "x := 1"}
	f.ComputeID()
	res := Result{ReviewState: "COMMENT", HeadSHA: "abc", Findings: []Finding{f}}
	if _, err := p.Post(context.Background(), res, PRState{}, "42"); err == nil {
		t.Fatal("expected walkthrough failure")
	}
	if reviewPosts != 1 {
		t.Fatalf("review posts = %d, want 1", reviewPosts)
	}
	// Re-run with state lost: the marker prevents a duplicate.
	patchFails = false
	p2 := &PRPoster{Target: p.Target, Client: srv.Client()}
	if _, err := p2.Post(context.Background(), res, PRState{}, "42"); err != nil {
		t.Fatal(err)
	}
	if reviewPosts != 1 {
		t.Fatalf("re-run duplicated the review (%d posts)", reviewPosts)
	}
}

func TestGitLabApproveFailureNonFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "bot"})
		case strings.Contains(r.URL.Path, "/discussions"):
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/approve"):
			w.WriteHeader(403)
			_, _ = w.Write([]byte("no"))
		default:
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		}
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "gitlab", Project: "1", IID: 1, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	_, err := p.Post(context.Background(), Result{ReviewState: "APPROVE", HeadSHA: "abc"}, PRState{}, "")
	if err != nil {
		t.Fatalf("approve failure must not fail Post: %v", err)
	}
	if len(p.Warnings) == 0 {
		t.Fatal("approve failure not recorded as warning")
	}
}

func TestSupersedeStaleRequestChanges(t *testing.T) {
	var gotBody string
	var gotComments int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
		case strings.Contains(r.URL.Path, "/pulls/5/comments"):
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/reviews"):
			var body struct {
				Body     string `json:"body"`
				Comments []any  `json:"comments"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotBody, gotComments = body.Body, len(body.Comments)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 2})
		case strings.Contains(r.URL.Path, "/issues/comments/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	prev := PRState{ReviewState: "REQUEST_CHANGES"}
	_, err := p.Post(context.Background(), Result{ReviewState: "COMMENT", HeadSHA: "abc", Summary: "clean"}, prev, "9")
	if err != nil {
		t.Fatal(err)
	}
	if gotBody == "" {
		t.Fatal("superseding review not submitted (or empty body)")
	}
	if gotComments != 0 {
		t.Fatalf("supersede review should carry no inline comments, got %d", gotComments)
	}
}

func TestMultiLineCommentStartSide(t *testing.T) {
	var payload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
		case strings.Contains(r.URL.Path, "/pulls/5/comments"):
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/pulls/5/reviews") && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/reviews"):
			_ = json.NewDecoder(r.Body).Decode(&payload)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1})
		default:
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 9})
		}
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	f := Finding{File: "a.go", Line: 3, EndLine: 5, Severity: SeverityWarning, Category: "logic", Title: "t", State: StateConfirmed, Evidence: "x"}
	f.ComputeID()
	if _, err := p.Post(context.Background(), Result{ReviewState: "COMMENT", Findings: []Finding{f}}, PRState{}, ""); err != nil {
		t.Fatal(err)
	}
	comments, _ := payload["comments"].([]any)
	if len(comments) != 1 {
		t.Fatalf("comments: %v", payload)
	}
	c := comments[0].(map[string]any)
	if c["start_side"] != "RIGHT" || c["side"] != "RIGHT" {
		t.Fatalf("multi-line comment missing start_side: %v", c)
	}
	if payload["body"] == nil || payload["body"] == "" {
		t.Fatal("COMMENT review must include a body")
	}
}

// --- Item 7: dismiss / ID integrity ----------------------------------

func TestStableFindingIDs(t *testing.T) {
	a := Finding{File: "a.go", Line: 10, Category: "logic", Evidence: "x := 1", Symbol: "f"}
	b := Finding{File: "a.go", Line: 25, Category: "logic", Evidence: "x := 1", Symbol: "f"}
	a.ComputeID()
	b.ComputeID()
	if a.ID != b.ID {
		t.Fatal("ID changed across a pure line shift")
	}
	c := Finding{File: "a.go", Line: 10, Category: "logic", Evidence: "x := 2", Symbol: "f"}
	c.ComputeID()
	if c.ID == a.ID {
		t.Fatal("different evidence produced the same ID")
	}
}

func TestResolveFindingIDAmbiguity(t *testing.T) {
	fs := []Finding{{ID: "abc123000000"}, {ID: "abc123ffffff"}}
	if _, err := ResolveFindingID(fs, "abc123"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous prefix not rejected: %v", err)
	}
	if _, err := ResolveFindingID(fs, ""); err == nil {
		t.Fatal("empty ID matched a finding")
	}
	f, err := ResolveFindingID(fs, "abc123f")
	if err != nil || f.ID != "abc123ffffff" {
		t.Fatalf("unique prefix: %+v %v", f, err)
	}
	if _, ok := FindFinding(fs, "abc123"); ok {
		t.Fatal("FindFinding returned an ambiguous match")
	}
}

func TestVanishedFindingResolvedGitLab(t *testing.T) {
	resolved := 0
	var walkBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "bot"})
		case strings.Contains(r.URL.Path, "/discussions/d1") && r.Method == http.MethodPut:
			resolved++
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "d1"})
		case strings.Contains(r.URL.Path, "/discussions"):
			_ = json.NewEncoder(w).Encode([]any{})
		case strings.Contains(r.URL.Path, "/notes"):
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			walkBody, _ = body["body"].(string)
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 3})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "gitlab", Project: "1", IID: 1, APIBase: srv.URL, Token: "x"}, Client: srv.Client()}
	old := Finding{File: "a.go", Line: 3, Category: "logic", Title: "old bug", Severity: SeverityWarning, Evidence: "x := 1"}
	old.ComputeID()
	prev := PRState{Posted: []string{old.ID}, PostedDetails: []PostedRecord{recordOf(old, "d1")}}
	st, err := p.Post(context.Background(), Result{ReviewState: "COMMENT", HeadSHA: "abc"}, prev, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved != 1 {
		t.Fatalf("vanished GitLab thread not resolved (%d)", resolved)
	}
	if !strings.Contains(walkBody, "Resolved since last review") {
		t.Fatalf("walkthrough does not show resolved finding:\n%s", walkBody)
	}
	if len(st.Posted) != 0 {
		t.Fatalf("resolved finding still in posted state: %v", st.Posted)
	}
}

// --- Item 8: command authorisation -----------------------------------

func TestCommandsAuthorisation(t *testing.T) {
	comments := []PRComment{{ID: "gh:1", Author: "mallory", Body: "@localci dismiss abc123def456"}}
	if cmds := NewCommands(comments, "", nil); len(cmds) != 0 {
		t.Fatalf("empty author honoured commands: %v", cmds)
	}
	comments2 := []PRComment{{ID: "gh:2", Author: "anuj", Body: "@localci review"}}
	if cmds := NewCommands(comments2, "Anuj", nil); len(cmds) != 1 {
		t.Fatalf("case-insensitive author not honoured: %v", cmds)
	}
	quoted := PRComment{ID: "gh:3", Author: "anuj", Body: "> @localci review\nsee \"@localci dismiss abc123def456\" for details"}
	if cmds := ParseCommands(quoted); len(cmds) != 0 {
		t.Fatalf("quoted mentions triggered commands: %v", cmds)
	}
	indented := PRComment{ID: "gh:4", Author: "anuj", Body: "  @localci review"}
	if cmds := ParseCommands(indented); len(cmds) != 1 {
		t.Fatalf("indented command not parsed: %v", cmds)
	}
}

// --- Item 9: judge / pipeline ----------------------------------------

func TestJudgeMergeSeverityAndCategory(t *testing.T) {
	crit := Finding{File: "a.go", Line: 5, Category: "logic", Severity: SeverityCritical, Confidence: 0.6, Source: "model", State: StateConfirmed, Title: "crit"}
	warn := Finding{File: "a.go", Line: 5, Category: "logic", Severity: SeverityWarning, Confidence: 0.9, Source: "model", State: StateConfirmed, Title: "warn"}
	kept, _ := Judge([]Finding{crit, warn}, Config{MinConfidence: 0.5, Tier: ModelTierMid}, nil, nil)
	if len(kept) != 1 || kept[0].Severity != SeverityCritical {
		t.Fatalf("merge downgraded severity: %+v", kept)
	}
	// Model "security" normalises onto the deterministic SQLi.
	det := Finding{File: "a.go", Line: 5, Category: "sql-injection", Severity: SeverityCritical, Confidence: 0.9, Source: "rule:x", State: StateConfirmed, Title: "det title"}
	mod := Finding{File: "a.go", Line: 5, Category: "security", Severity: SeverityWarning, Confidence: 0.9, Source: "model", State: StateConfirmed, Title: "SQL injection here", Evidence: "SELECT * FROM t"}
	kept, _ = Judge([]Finding{det, mod}, Config{MinConfidence: 0.5, Tier: ModelTierMid}, map[string]bool{dedupeKey(det): true}, nil)
	if len(kept) != 1 || kept[0].Title != "det title" || kept[0].Category != "sql-injection" {
		t.Fatalf("category normalisation/dedupe failed: %+v", kept)
	}
	if got := NormalizeCategory("totally-unknown", "x", "y"); got != "other" {
		t.Fatalf("unknown category = %q, want other", got)
	}
}

func TestJudgeConfidenceFloorNeedsValidation(t *testing.T) {
	nv := Finding{File: "a.go", Line: 9, Category: "logic", Severity: SeverityCritical, Confidence: 0.01, Source: "model", State: StateNeedsValidation}
	kept, _, dropped := JudgeDetailed([]Finding{nv}, Config{MinConfidence: 0.5}, nil, nil)
	if len(kept) != 0 || dropped != 1 {
		t.Fatalf("low-confidence needs-validation kept: kept=%v dropped=%d", kept, dropped)
	}
}

func TestUnknownVerdictNeedsValidation(t *testing.T) {
	content := "package a\nfunc f() { x := 1; _ = x }\n"
	fd := bmkFD("a.go", content, 2)
	cs := ChangeSet{Files: []FileDiff{fd}}
	spec := EvalProviderSpec{
		Findings: []Finding{{File: "a.go", Line: 2, Category: "logic", Severity: SeverityWarning, Confidence: 0.9, Title: "t", Evidence: "func f() { x := 1; _ = x }"}},
		Verdicts: map[string]Verdict{"logic": {Verdict: "bogus-verdict"}},
	}
	pipe := &Pipeline{Cfg: DefaultConfig(), Provider: fakeProvider{spec: spec}, Dir: t.TempDir()}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].State != StateNeedsValidation {
		t.Fatalf("bogus verdict not downgraded: %+v", res.Findings)
	}
}

type errProvider struct{ reviewErr, verifyErr error }

func (e errProvider) Review(ctx context.Context, req ReviewRequest) ([]Finding, error) {
	if e.reviewErr != nil {
		return nil, e.reviewErr
	}
	return []Finding{{File: req.Chunk.File, Line: req.Chunk.AddedLines[0], Category: "logic", Severity: SeverityWarning, Confidence: 0.9, Title: "t", Evidence: "func f() { x := 1; _ = x }", Source: "model", State: StateConfirmed}}, nil
}
func (e errProvider) Verify(ctx context.Context, f Finding, c string) (Verdict, error) {
	if e.verifyErr != nil {
		return Verdict{}, e.verifyErr
	}
	return Verdict{Verdict: StateConfirmed}, nil
}

func TestProviderDegradation(t *testing.T) {
	content := "package a\nvar api_key = \"sk-live-1234567890abcdef\"\nfunc f() { x := 1; _ = x }\n"
	fd := bmkFD("a.go", content, 2, 3)
	cs := ChangeSet{Files: []FileDiff{fd}}
	// Total provider unavailability: deterministic findings stand.
	pipe := &Pipeline{Cfg: DefaultConfig(), Provider: errProvider{reviewErr: fmt.Errorf("connection refused")}, Dir: t.TempDir()}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if !res.ModelUnavailable || len(catsOf(res.Findings)["hardcoded-secret"]) != 1 {
		t.Fatalf("deterministic-only fallback failed: %+v", res)
	}
	if ExitCode(res, SeverityWarning) != 1 {
		t.Fatal("exit code should come from deterministic findings")
	}
	// Verifier error degrades one finding, not the run.
	pipe2 := &Pipeline{Cfg: DefaultConfig(), Provider: errProvider{verifyErr: fmt.Errorf("verifier down")}, Dir: t.TempDir()}
	res2, err := pipe2.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res2.Findings {
		if f.Category == "logic" && f.State == StateNeedsValidation {
			found = true
		}
	}
	if !found {
		t.Fatalf("verifier error did not degrade to needs-validation: %+v", res2.Findings)
	}
}

func TestChunkFindingsCap(t *testing.T) {
	var fs []Finding
	for i := 0; i < 60; i++ {
		fs = append(fs, Finding{File: "a.go", Line: i + 1, Category: "logic", Severity: SeverityInfo, Confidence: 0.5, Source: "model"})
	}
	fs[59].Severity = SeverityCritical
	out := capChunkFindings(fs)
	if len(out) != 50 {
		t.Fatalf("cap = %d, want 50", len(out))
	}
	if out[0].Severity != SeverityCritical {
		t.Fatal("cap did not keep highest severity first")
	}
}

func TestRoutedTierRequiresFrontier(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".localci", "review.yaml"), []byte("tier: routed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("routed tier without frontier accepted")
	}
}

func TestProviderRetriesAndExtractJSON(t *testing.T) {
	old := chatRetryBackoff
	chatRetryBackoff = time.Millisecond
	defer func() { chatRetryBackoff = old }()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ResponseFormat != nil {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":{"message":"response_format unsupported"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": `{"findings":[]}`}}},
		})
	}))
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	if _, err := p.Review(context.Background(), ReviewRequest{Chunk: Chunk{File: "a.go", Text: "1: x"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("400 fallback calls = %d, want 2", calls)
	}
	// 429 then success.
	calls = 0
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(429)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": `{"findings":[]}`}}},
		})
	}))
	defer srv2.Close()
	p2 := &HTTPProvider{BaseURL: srv2.URL, Model: "m", Client: srv2.Client()}
	if _, err := p2.Review(context.Background(), ReviewRequest{Chunk: Chunk{File: "a.go", Text: "1: x"}}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("429 retry calls = %d, want 2", calls)
	}
	// Two JSON objects: first complete object wins.
	var mf modelFindings
	if err := json.Unmarshal([]byte(extractJSON(`{"findings":[]} {"extra":1}`)), &mf); err != nil {
		t.Fatalf("extractJSON two-object: %v", err)
	}
	if got := extractJSON("prose {\"a\":{\"b\":\"}\"}} tail"); got != `{"a":{"b":"}"}}` {
		t.Fatalf("extractJSON balanced scan: %q", got)
	}
}

// --- Item 10: rules precision ----------------------------------------

func TestSQLRulesPrecision(t *testing.T) {
	// ExecContext sink with concat.
	fd := FileDiff{Path: "x.go", AddedLines: []AddedLine{{Line: 1, Text: `db.ExecContext(ctx, "SELECT * FROM t WHERE id="+id)`}}}
	if len(catsOf(regexRules(fd))["sql-injection"]) != 1 {
		t.Fatal("ExecContext SQLi missed")
	}
	// Parameterised LIKE: % only in argument expressions.
	fd = FileDiff{Path: "x.go", AddedLines: []AddedLine{{Line: 1, Text: `db.Query("SELECT * FROM t WHERE n LIKE ?", "%"+v+"%")`}}}
	if len(catsOf(regexRules(fd))["sql-injection"]) != 0 {
		t.Fatal("parameterised LIKE flagged")
	}
	// AST flow: Sprintf build -> QueryContext sink, flagged once at sink.
	content := "package x\n\nimport (\n\t\"context\"\n\t\"database/sql\"\n\t\"fmt\"\n)\n\nfunc Find(ctx context.Context, db *sql.DB, id string) {\n\tq := fmt.Sprintf(\"SELECT * FROM t WHERE id = %s\", id)\n\tdb.QueryContext(ctx, q)\n}\n"
	fd = bmkFD("x.go", content, 10, 11)
	got := catsOf(RunRules(ChangeSet{Files: []FileDiff{fd}}))["sql-injection"]
	if len(got) != 1 || got[0].Line != 11 {
		t.Fatalf("AST flow should flag once at sink line 11: %v", got)
	}
}

func TestBareExceptSwallowOnly(t *testing.T) {
	content := "def f():\n    try:\n        g()\n    except:\n        raise\n"
	fd := bmkFD("x.py", content, 4)
	if len(catsOf(regexRules(fd))["ignored-error"]) != 0 {
		t.Fatal("bare except with raise flagged")
	}
	content = "def f():\n    try:\n        g()\n    except:\n        pass\n"
	fd = bmkFD("x.py", content, 4)
	if len(catsOf(regexRules(fd))["ignored-error"]) != 1 {
		t.Fatal("bare except with pass not flagged")
	}
	// Multi-line empty JS catch.
	fd = FileDiff{Path: "x.js", Content: "try { f(); } catch (e) {\n}\n", AddedLines: []AddedLine{{Line: 1, Text: "try { f(); } catch (e) {"}}}
	if len(catsOf(regexRules(fd))["ignored-error"]) != 1 {
		t.Fatal("multi-line empty catch not flagged")
	}
}

func TestMapDerefGuards(t *testing.T) {
	content := "package a\nvar users map[string]*User\nfunc f(id string) string {\n u := users[id]\n if u != nil {\n  return u.Name\n }\n return \"\"\n}\n"
	fd := bmkFD("a.go", content, 4)
	if len(catsOf(goASTRules(fd))["nil-deref"]) != 0 {
		t.Fatal("nil-guarded deref flagged")
	}
	content = "package a\nvar users map[string]*User\nfunc f(id string) string {\n u := users[id]\n if u == nil {\n  return \"\"\n }\n return u.Name\n}\n"
	fd = bmkFD("a.go", content, 4)
	if len(catsOf(goASTRules(fd))["nil-deref"]) != 0 {
		t.Fatal("early-exit-guarded deref flagged")
	}
	content = "package a\nvar users map[string]*User\nfunc f(id string) string {\n u := users[id]\n return u.Name\n}\n"
	fd = bmkFD("a.go", content, 4)
	if len(catsOf(goASTRules(fd))["nil-deref"]) != 1 {
		t.Fatal("unguarded deref not flagged")
	}
}

func TestIgnoredErrorPrecision(t *testing.T) {
	content := "package a\nfunc g() {\n _ = len(\"abc\")\n v, _ := cache.Get(\"k\")\n _ = v\n}\n"
	fd := bmkFD("a.go", content, 3, 4)
	if len(catsOf(goASTRules(fd))["ignored-error"]) != 0 {
		t.Fatal("len/cache.Get flagged as ignored-error")
	}
	content = "package a\nimport \"net/http\"\nfunc g() {\n resp, _ := http.Get(\"https://x\")\n _ = resp\n}\n"
	fd = bmkFD("a.go", content, 4)
	if len(catsOf(goASTRules(fd))["ignored-error"]) != 1 {
		t.Fatal("http.Get error blanking not flagged")
	}
}

func TestRaceRulePrecision(t *testing.T) {
	// init() mutation exempt.
	content := "package a\nvar m = map[string]int{}\nfunc init() {\n m[\"x\"] = 1\n}\n"
	fd := bmkFD("a.go", content, 4)
	if len(catsOf(goASTRules(fd))["race"]) != 0 {
		t.Fatal("init() mutation flagged as race")
	}
	// sync mentioned only in a comment does not protect.
	content = "package a\n// uses sync elsewhere\nvar m = map[string]int{}\nfunc f() {\n m[\"x\"] = 1\n}\n"
	fd = bmkFD("a.go", content, 5)
	if len(catsOf(goASTRules(fd))["race"]) != 1 {
		t.Fatal("sync-in-comment suppressed race finding")
	}
	// Unrelated mutex never locked in the mutating function.
	content = "package a\nimport \"sync\"\nvar mu sync.Mutex\nvar m = map[string]int{}\nfunc f() {\n m[\"x\"] = 1\n}\n"
	fd = bmkFD("a.go", content, 6)
	if len(catsOf(goASTRules(fd))["race"]) != 1 {
		t.Fatal("unrelated mutex suppressed race finding")
	}
	// Locked mutation is fine.
	content = "package a\nimport \"sync\"\nvar mu sync.Mutex\nvar m = map[string]int{}\nfunc f() {\n mu.Lock()\n defer mu.Unlock()\n m[\"x\"] = 1\n}\n"
	fd = bmkFD("a.go", content, 8)
	if len(catsOf(goASTRules(fd))["race"]) != 0 {
		t.Fatal("locked mutation flagged")
	}
	// delete() and append mutations.
	content = "package a\nvar m = map[string]int{}\nvar s []int\nfunc f() {\n delete(m, \"x\")\n s = append(s, 1)\n}\n"
	fd = bmkFD("a.go", content, 5, 6)
	if len(catsOf(goASTRules(fd))["race"]) != 2 {
		t.Fatalf("delete/append mutations not flagged: %v", goASTRules(fd))
	}
}

func TestTypeAssertionForms(t *testing.T) {
	content := "package a\nfunc f(v any) int {\n var x = v.(int)\n return x\n}\nfunc g(v any) int {\n return v.(int)\n}\n"
	fd := bmkFD("a.go", content, 3, 7)
	if len(catsOf(goASTRules(fd))["nil-deref"]) != 2 {
		t.Fatalf("var/return assertions not flagged: %v", goASTRules(fd))
	}
}

func TestXSSForms(t *testing.T) {
	for _, line := range []string{
		"el.innerHTML += userInput",
		"el.insertAdjacentHTML('beforeend', userInput)",
		"el.outerHTML = userInput",
	} {
		fd := FileDiff{Path: "x.js", AddedLines: []AddedLine{{Line: 1, Text: line}}}
		if len(catsOf(regexRules(fd))["xss"]) != 1 {
			t.Errorf("XSS form not flagged: %q", line)
		}
	}
}

// --- Item 11: chunking ------------------------------------------------

func TestChunkingGuards(t *testing.T) {
	var b strings.Builder
	b.WriteString("package a\nfunc big() {\n")
	for i := 0; i < 500; i++ {
		b.WriteString("x := 1\n")
	}
	b.WriteString("}\n")
	fd := bmkFD("a.go", b.String(), 450)
	for _, c := range ChunkFile(fd, ModelTierMid) {
		if len(c.AddedLines) == 0 && len(c.RemovedLines) == 0 {
			t.Fatal("chunk with no added lines produced")
		}
		if len(c.Text) > maxChunkBytes+64 {
			t.Fatalf("chunk text %d bytes exceeds cap", len(c.Text))
		}
	}
	// clippedWindows respects maxLines.
	var b2 strings.Builder
	b2.WriteString("package a\nvar (\n")
	for i := 0; i < 300; i++ {
		b2.WriteString(fmt.Sprintf("v%d = %d\n", i, i))
	}
	b2.WriteString(")\nfunc f() {}\n")
	var added []int
	for ln := 3; ln <= 302; ln += 5 {
		added = append(added, ln)
	}
	fd2 := bmkFD("a.go", b2.String(), added...)
	for _, c := range ChunkFile(fd2, ModelTierSmall) {
		if c.EndLine-c.StartLine+1 > 120 {
			t.Fatalf("clipped chunk exceeds maxLines: %d-%d", c.StartLine, c.EndLine)
		}
	}
	// splitChunk with maxLines<1 terminates.
	_ = splitChunk(fd, 1, 10, []int{5}, 0)
	// Byte cap truncation marker.
	long := FileDiff{Path: "x.js", Content: strings.Repeat("a", 100000) + "\n", AddedLines: []AddedLine{{Line: 1, Text: "x"}}}
	chunks := ChunkFile(long, ModelTierMid)
	if len(chunks) == 0 || !strings.Contains(chunks[0].Text, "truncated at 64KB") {
		t.Fatal("byte cap truncation marker missing")
	}
	// Long lines skipped by regex rules and counted.
	fd3 := FileDiff{Path: "x.go", AddedLines: []AddedLine{{Line: 1, Text: `api_key = "sk-live-1234567890abcdef"` + strings.Repeat(" ", 70000)}}}
	_, skipped := regexRulesCounted(fd3)
	if skipped != 1 {
		t.Fatalf("long line skipped count = %d, want 1", skipped)
	}
}

// --- Item 12: diff parser ---------------------------------------------

func TestDiffParserFixes(t *testing.T) {
	diff := "diff --git a/x.txt b/x.txt\n--- a/x.txt\n+++ b/x.txt\n@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n\\ No newline at end of file\n"
	files := ParseUnifiedDiff(diff)
	if len(files) != 1 || len(files[0].AddedLines) != 1 || files[0].AddedLines[0].Line != 1 {
		t.Fatalf("no-newline marker shifted line numbers: %+v", files)
	}
	// +++ inside a hunk is an added line.
	diff = "diff --git a/x.txt b/x.txt\n--- a/x.txt\n+++ b/x.txt\n@@ -1,1 +1,2 @@\n ctx\n+++ added\n"
	files = ParseUnifiedDiff(diff)
	if len(files) != 1 || files[0].Path != "x.txt" || len(files[0].AddedLines) != 1 || files[0].AddedLines[0].Text != "++ added" {
		t.Fatalf("in-hunk +++ mishandled: %+v", files)
	}
	// C-quoted path with octal escapes.
	diff = "diff --git \"a/caf\\303\\251.go\" \"b/caf\\303\\251.go\"\n--- \"a/caf\\303\\251.go\"\n+++ \"b/caf\\303\\251.go\"\n@@ -0,0 +1 @@\n+package cafe\n"
	files = ParseUnifiedDiff(diff)
	if len(files) != 1 || files[0].Path != "café.go" {
		t.Fatalf("C-quoted path not unquoted: %+v", files)
	}
	// Out-of-range hunk start is a clean error.
	bad := "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,1 +99999999,1 @@\n+x\n"
	if _, err := ParseUnifiedDiffChecked(bad); err == nil {
		t.Fatal("out-of-range hunk start accepted")
	}
	if got := numberedLines("a\nb\n", 0, 1); !strings.HasPrefix(got, "1: ") {
		t.Fatalf("numberedLines ln<1 guard: %q", got)
	}
}

// --- Item 13: cross-file precision ------------------------------------

func TestCrossFilePrecision(t *testing.T) {
	// Ambiguous method name package-wide: Other.Save in a sibling
	// file makes Store.Save callers unresolvable — no finding.
	base := map[string]string{"a.go": "package a\ntype Store struct{}\nfunc (s *Store) Save(x int) {}\n"}
	files := map[string]string{
		"a.go": "package a\ntype Store struct{}\nfunc (s *Store) Save(x int, y int) {}\n",
		"b.go": "package a\ntype Other struct{}\nfunc (o *Other) Save(x int) {}\n",
		"c.go": "package a\nfunc Use(o *Other) {\n o.Save(1)\n}\n",
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	fd := bmkFD("a.go", files["a.go"], 3)
	fs := RunCrossFileRules(ChangeSet{Files: []FileDiff{fd}}, ix, base)
	for _, f := range fs {
		if strings.Contains(f.Title, "Save") {
			t.Fatalf("ambiguous-method FP: %s", f.Title)
		}
	}
	// Balanced-paren signatures.
	if !compatibleSignature("(func(int) error) error", "(func(int) error, ...string) error") {
		t.Fatal("func-param variadic compat should be true")
	}
	// Missing-test-update anchored outside the diff is ContextOnly.
	files2 := map[string]string{
		"a.go":      "package a\nfunc Foo() int {\n return 1\n}\n",
		"a_test.go": "package a\nimport \"testing\"\nfunc TestFoo(t *testing.T) {}\n",
	}
	ix2 := BuildIndexFromContents(files2, DefaultConfig())
	fd2 := bmkFD("a.go", files2["a.go"], 3)
	fs2 := RunCrossFileRules(ChangeSet{Files: []FileDiff{fd2}}, ix2, nil)
	if len(fs2) != 1 || !fs2[0].ContextOnly {
		t.Fatalf("missing-test finding should be ContextOnly: %+v", fs2)
	}
	// PostSuggestionComment respects ContextOnly.
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 1, APIBase: "http://127.0.0.1:1", Token: "x"}}
	f := Finding{File: "a.go", Line: 2, ContextOnly: true, State: StateConfirmed, SuggestionReady: true, Suggestion: "x"}
	f.ComputeID()
	if err := p.PostSuggestionComment(context.Background(), f, "sha"); err == nil {
		t.Fatal("ContextOnly suggestion comment posted")
	}
}

func TestCallersOfExcludesFieldRefs(t *testing.T) {
	files := map[string]string{
		"a.go": "package a\ntype Store struct{}\nfunc (s *Store) Save(x int) {}\n",
		"b.go": "package a\nvar f = (*Store).Save\n",
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	var save Symbol
	for _, s := range ix.Definitions("Save") {
		save = s
	}
	if callers := ix.CallersOf(save); len(callers) != 0 {
		t.Fatalf("method-value ref counted as caller: %v", callers)
	}
}

// --- Item 14: learnings ------------------------------------------------

func TestLearningsEvidenceKey(t *testing.T) {
	f1 := Finding{File: "a.go", Line: 99, Category: "logic", Severity: SeverityCritical, Title: "bug one", Evidence: "x := compute()"}
	f2 := Finding{File: "a.go", Line: 5, Category: "logic", Severity: SeverityCritical, Title: "different bug", Evidence: "y := other()"}
	ls := []Learning{{Category: "logic", Path: "a.go", EvidenceHash: f1.EvidenceHash()}}
	if !Suppressed(f1, ls) {
		t.Fatal("evidence-hash learning did not suppress its finding")
	}
	if Suppressed(f2, ls) {
		t.Fatal("evidence-hash learning suppressed a different bug")
	}
	// Generalize suppresses by category+path.
	ls = []Learning{{Category: "logic", Path: "a.go", EvidenceHash: f1.EvidenceHash(), Generalize: true}}
	if !Suppressed(f2, ls) {
		t.Fatal("generalized learning did not suppress")
	}
	// Secrets: category-only never suppresses; hash match does.
	sec := Finding{File: "a.go", Category: "hardcoded-secret", Evidence: `api_key = "***"`}
	ls = []Learning{{Category: "hardcoded-secret", Path: "a.go", Generalize: true}}
	if Suppressed(sec, ls) {
		t.Fatal("category-only learning suppressed a secret")
	}
	ls = []Learning{{Category: "hardcoded-secret", Path: "a.go", EvidenceHash: sec.EvidenceHash()}}
	if !Suppressed(sec, ls) {
		t.Fatal("hash-matched secret learning did not suppress")
	}
}

func TestGlobSemantics(t *testing.T) {
	cases := []struct {
		pat, path string
		want      bool
	}{
		{"src/**/x.go", "src/x.go", true},
		{"src/**/x.go", "src/a/x.go", true},
		{"src/**/x.go", "src/a/b/x.go", true},
		{"src/*.go", "src/a/x.go", false},
		{"src/*.go", "src/x.go", true},
		{"*.go", "deep/nested/x.go", true},
		{"api/**", "api/handler.go", true},
		{"api/**", "api", true},
		{"**/*.go", "x.go", true},
		{"**/*.go", "a/b/x.go", true},
		{"src/*.go", "other/x.go", false},
	}
	for _, c := range cases {
		if got := MatchGlob(c.pat, c.path); got != c.want {
			t.Errorf("MatchGlob(%q,%q)=%v want %v", c.pat, c.path, got, c.want)
		}
	}
}

func TestCorruptLearningsWarnContinue(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".localci", "learnings.yaml"), []byte("dismissed: [unclosed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLearnings(dir); err == nil {
		t.Fatal("corrupt learnings parsed without error")
	}
	fd := bmkFD("a.go", "package a\nvar api_key = \"sk-live-1234567890abcdef\"\n", 2)
	pipe := &Pipeline{Cfg: DefaultConfig(), Dir: dir}
	res, err := pipe.Run(context.Background(), ChangeSet{Files: []FileDiff{fd}})
	if err != nil {
		t.Fatalf("corrupt learnings killed the review: %v", err)
	}
	if len(res.Findings) == 0 {
		t.Fatal("review produced no findings despite corrupt learnings")
	}
	joined := strings.Join(res.EscalationHint, "\n")
	if !strings.Contains(joined, "learnings") {
		t.Fatalf("no learnings warning surfaced: %v", res.EscalationHint)
	}
}

func TestAppendLearningDedupe(t *testing.T) {
	dir := t.TempDir()
	f := Finding{File: "a.go", Category: "logic", Evidence: "x := 1"}
	if err := AppendLearning(dir, f, "n"); err != nil {
		t.Fatal(err)
	}
	if err := AppendLearning(dir, f, "n"); err != nil {
		t.Fatal(err)
	}
	ls, err := LoadLearnings(dir)
	if err != nil || len(ls) != 1 {
		t.Fatalf("dedupe failed: %v %v", ls, err)
	}
	if ls[0].EvidenceHash != f.EvidenceHash() {
		t.Fatalf("evidence hash not stored: %+v", ls[0])
	}
}

// --- Item 15: fix verification -----------------------------------------

func TestFixCacheUnavailableNotStuck(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nfunc F() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mk := func() Result {
		f := Finding{File: "a.go", Line: 2, Evidence: "func F() int { return 1 }", Suggestion: "func F() int { return 2 }", State: StateConfirmed, Category: "logic"}
		f.ComputeID()
		return Result{Findings: []Finding{f}}
	}
	failRunner := func(ctx context.Context, d string, cmd []string) (int, string, error) {
		return 0, "", fmt.Errorf("docker absent")
	}
	res := mk()
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{Runner: failRunner})
	if res.Findings[0].FixVerified {
		t.Fatal("unavailable runner verified the fix")
	}
	okRunner := func(ctx context.Context, d string, cmd []string) (int, string, error) { return 0, "ok", nil }
	res2 := mk()
	VerifyFixes(context.Background(), dir, nil, &res2, FixVerifyOptions{Runner: okRunner})
	if !res2.Findings[0].FixVerified {
		t.Fatalf("unavailable outcome was cached: %q", res2.Findings[0].FixNote)
	}
}

func TestFixCacheKeyIncludesTreeAndOptions(t *testing.T) {
	f := Finding{File: "a.go", Line: 1, Evidence: "x", Suggestion: "y"}
	k1 := fixCacheKey(f, "content", "tree1", FixVerifyOptions{})
	k2 := fixCacheKey(f, "content", "tree2", FixVerifyOptions{})
	k3 := fixCacheKey(f, "content", "tree1", FixVerifyOptions{SkipTests: true})
	if k1 == k2 || k1 == k3 {
		t.Fatal("cache key ignores tree hash or verify options")
	}
}

func TestApplyFixesEndLineRange(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("l1\nl2\nl3\nl4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Finding{File: "a.go", Line: 2, EndLine: 3, Evidence: "l2\nl3", Suggestion: "REPLACED", State: StateConfirmed}
	f.ComputeID()
	applied, _, err := ApplyFixes(dir, Result{Findings: []Finding{f}})
	if err != nil || len(applied) != 1 {
		t.Fatalf("apply: %v %v", applied, err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "a.go"))
	if string(data) != "l1\nREPLACED\nl4\n" {
		t.Fatalf("EndLine range not replaced: %q", data)
	}
}

func TestFixSyntaxCheckedLabel(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.py"), []byte("x = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Finding{File: "x.py", Line: 1, Evidence: "x = 1", Suggestion: "x = 2", State: StateConfirmed, Category: "logic"}
	f.ComputeID()
	res := Result{Findings: []Finding{f}}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{SkipTests: true})
	if res.Findings[0].FixVerified || !strings.Contains(res.Findings[0].FixNote, "syntax-checked") {
		t.Fatalf("parse-only outcome mislabelled: %+v", res.Findings[0])
	}
}

func TestFixMaterialisesWorkingTree(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git unavailable")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\nfunc F() int { return 1 }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "helper.txt"), []byte("committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "-A")
	git("commit", "-qm", "init")
	// Uncommitted working-tree change the fix test must see.
	if err := os.WriteFile(filepath.Join(dir, "helper.txt"), []byte("working-tree\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Finding{File: "a.go", Line: 2, Evidence: "func F() int { return 1 }", Suggestion: "func F() int { return 2 }", State: StateConfirmed, Category: "logic"}
	f.ComputeID()
	res := Result{Findings: []Finding{f}}
	sawWorkingTree := false
	runner := func(ctx context.Context, d string, cmd []string) (int, string, error) {
		data, err := os.ReadFile(filepath.Join(d, "helper.txt"))
		if err == nil && string(data) == "working-tree\n" {
			sawWorkingTree = true
		}
		return 0, "ok", nil
	}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{Runner: runner})
	if !sawWorkingTree {
		t.Fatal("fix verification tested HEAD, not the working tree")
	}
}

func TestGoVetBaseline(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		home, _ := os.UserHomeDir()
		goBin = filepath.Join(home, "workspace/tools/go1.26.11/bin/go")
		if _, serr := os.Stat(goBin); serr != nil {
			t.Skip("go toolchain unavailable")
		}
		t.Setenv("PATH", filepath.Dir(goBin)+":"+os.Getenv("PATH"))
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module x\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing vet failure (printf %d with string) unrelated
	// to the patched line.
	content := "package a\n\nimport \"fmt\"\n\nfunc F() int {\n\tfmt.Sprintf(\"%d\", \"x\")\n\treturn 1\n}\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	f := Finding{File: "a.go", Line: 7, Evidence: "return 1", Suggestion: "\treturn 2", State: StateConfirmed, Category: "logic"}
	f.ComputeID()
	res := Result{Findings: []Finding{f}}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{SkipTests: true})
	if strings.Contains(res.Findings[0].FixNote, "go vet failed") {
		t.Fatalf("pre-existing vet failure downgraded the fix: %q", res.Findings[0].FixNote)
	}
	if !res.Findings[0].FixVerified {
		t.Fatalf("fix should verify (build) with baseline vet failure: %+v", res.Findings[0])
	}
}

// --- Item 16: retrieval guard ------------------------------------------

func TestRetrievalGuard(t *testing.T) {
	files := map[string]string{
		"a/store.go": "package a\nfunc Close() {}\n",
		"b/other.go": "package b\nfunc Close() {}\n",
		"c/use.go":   "package c\nfunc Use() { Close() }\n",
	}
	ix := BuildIndexFromContents(files, DefaultConfig())
	fd := bmkFD("c/use.go", files["c/use.go"], 2)
	chunks := ChunkFile(fd, ModelTierMid)
	if len(chunks) == 0 {
		t.Fatal("no chunks")
	}
	block := RetrieveContext(context.Background(), ix, fd, chunks[0], DefaultConfig(), nil, nil)
	joined := strings.Join(block.Files, ",")
	if strings.Contains(joined, "a/store.go") || strings.Contains(joined, "b/other.go") {
		t.Fatalf("unrelated Close definitions retrieved: %v", block.Files)
	}
	// Same-package definition is retrieved.
	files2 := map[string]string{
		"a/store.go": "package a\nfunc Close() {}\n",
		"a/use.go":   "package a\nfunc Use() { Close() }\n",
	}
	ix2 := BuildIndexFromContents(files2, DefaultConfig())
	fd2 := bmkFD("a/use.go", files2["a/use.go"], 2)
	chunks2 := ChunkFile(fd2, ModelTierMid)
	block2 := RetrieveContext(context.Background(), ix2, fd2, chunks2[0], DefaultConfig(), nil, nil)
	if !strings.Contains(strings.Join(block2.Files, ","), "a/store.go") {
		t.Fatalf("same-package definition not retrieved: %v", block2.Files)
	}
}

// --- Item 17: sensitive paths ------------------------------------------

func TestSensitiveAndMigrationPaths(t *testing.T) {
	if SensitivePath("docs/author-guide.md") {
		t.Fatal("author-guide marked sensitive (substring FP)")
	}
	if !SensitivePath(".gitlab-ci.yml") {
		t.Fatal(".gitlab-ci.yml not sensitive")
	}
	if !SensitivePath("internal/login/handler.go") {
		t.Fatal("login path not sensitive")
	}
	if !SensitivePath("Dockerfile") || !SensitivePath("infra/main.tf") {
		t.Fatal("Dockerfile/*.tf not sensitive")
	}
	if !IsMigrationPath("prisma/schema.prisma") {
		t.Fatal("prisma schema not a migration")
	}
	if !IsMigrationPath("db/migrations/001.sql") || !IsMigrationPath("db/schema.rb") {
		t.Fatal("db migration paths not detected")
	}
}

// --- Item 18: linters ---------------------------------------------------

func TestGofmtAnchorAndParseFinding(t *testing.T) {
	dir := t.TempDir()
	content := "package a\nfunc  F()  {}\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	fd := bmkFD("a.go", content, 2)
	byPath := map[string]FileDiff{"a.go": fd}
	if _, err := exec.LookPath("gofmt"); err == nil {
		fs := runGofmt(dir, []string{"a.go"}, byPath)
		if len(fs) != 1 || fs[0].Line != 2 || fs[0].ContextOnly {
			t.Fatalf("gofmt finding not anchored to first added line: %+v", fs)
		}
	}
	// ESLint severity mapping.
	es := parseESLint([]byte(`[{"filePath":"/repo/a.js","messages":[{"line":1,"severity":2,"message":"m","ruleId":"no-unused-vars"},{"line":2,"severity":2,"message":"m","ruleId":"security/detect-eval-with-expression"},{"line":3,"severity":1,"message":"m","ruleId":"semi"}]}]`), "/repo")
	if len(es) != 3 || es[0].Severity != SeverityWarning || es[1].Severity != SeverityCritical || es[2].Severity != SeverityInfo {
		t.Fatalf("eslint severity mapping: %+v", es)
	}
	// Parse failure is a deterministic finding.
	broken := bmkFD("b.go", "package b\nfunc Broken( {\n", 2)
	fs := RunRules(ChangeSet{Files: []FileDiff{broken}})
	if len(catsOf(fs)["parse-error"]) != 1 {
		t.Fatalf("parse failure not flagged: %v", fs)
	}
}

// --- Item 19: index hardening -------------------------------------------

func TestIndexHardening(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".localci", "index"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Structural invalidity -> error (rebuild), never panic.
	if err := os.WriteFile(indexPath(dir), []byte(`{"version":4,"files":null}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIndex(dir); err == nil {
		t.Fatal("structurally invalid index loaded")
	}
	// Nil file entries dropped.
	if err := os.WriteFile(indexPath(dir), []byte(`{"version":4,"files":{"a.go":null}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ix, err := LoadIndex(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ix.Files) != 0 {
		t.Fatalf("nil file entry not dropped: %v", ix.Files)
	}
	// Corrupt ranges clamped/dropped on derive.
	ix2 := BuildIndexFromContents(map[string]string{"a.go": "package a\nfunc F() {}\n"}, DefaultConfig())
	fi := ix2.Files["a.go"]
	fi.Symbols[0].EndLine = 999999
	fi.Refs = append(fi.Refs, Ref{Name: "F", File: "a.go", Line: 999999})
	ix2.derive()
	if fi.Symbols[0].EndLine > 3 {
		t.Fatalf("EndLine not clamped: %d", fi.Symbols[0].EndLine)
	}
	for _, r := range ix2.References("F") {
		if r.Line > 3 {
			t.Fatal("out-of-range ref not dropped")
		}
	}
	// ChangedSymbols with a huge EndLine still answers via the
	// added-line set.
	fi.Symbols[0].EndLine = 999999
	fd := bmkFD("a.go", "package a\nfunc F() {}\n", 2)
	if got := ix2.ChangedSymbols(fd); len(got) != 1 {
		t.Fatalf("ChangedSymbols: %v", got)
	}
	// docAround clamps instead of slicing out of range.
	if _, ok := ix2.docAround("a.go", 999999); !ok {
		t.Fatal("docAround beyond EOF should clamp")
	}
}

// --- Item 20: PR-mode empty change set ----------------------------------

func TestPREmptyChangeSetStillChecks(t *testing.T) {
	pipe := &Pipeline{
		Cfg: DefaultConfig(), Dir: t.TempDir(), PRMode: true,
		PRMeta: PRMeta{Title: "feat: x", Body: "", Author: "anuj"},
	}
	res, err := pipe.Run(context.Background(), ChangeSet{Tier: TierTrivial})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Checks) == 0 {
		t.Fatal("pre-merge checks not run on empty PR change set")
	}
	if res.ReviewState != "REQUEST_CHANGES" {
		t.Fatalf("empty PR with failing required check: state=%s", res.ReviewState)
	}
	if ExitCode(res, SeverityWarning) != 1 {
		t.Fatal("exit code should come from checks")
	}
}

// --- Item 21: default tier ----------------------------------------------

func TestDefaultTierSelection(t *testing.T) {
	dir := t.TempDir()
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tier != ModelTierSmall {
		t.Fatalf("default qwen tier = %s, want small", cfg.Tier)
	}
	if err := os.MkdirAll(filepath.Join(dir, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".localci", "review.yaml"), []byte("provider:\n  model: qwen2.5-coder:32b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tier != ModelTierMid {
		t.Fatalf("non-default model tier = %s, want mid", cfg.Tier)
	}
	if err := os.WriteFile(filepath.Join(dir, ".localci", "review.yaml"), []byte("provider:\n  model: qwen2.5-coder:7b\ntier: frontier\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Tier != ModelTierFrontier {
		t.Fatalf("explicit tier overridden: %s", cfg.Tier)
	}
}

// --- Item 7 (cont.): dismiss prefix through the pipeline ----------------

func TestDismissPrefixResolvedBeforePipeline(t *testing.T) {
	content := "package a\nfunc f() { x := 1; _ = x }\n"
	fd := bmkFD("a.go", content, 2)
	cs := ChangeSet{Files: []FileDiff{fd}}
	spec := EvalProviderSpec{Findings: []Finding{{File: "a.go", Line: 2, Category: "logic", Severity: SeverityWarning, Confidence: 0.9, Title: "t", Evidence: "func f() { x := 1; _ = x }"}}}
	probe := spec.Findings[0]
	probe.Symbol = "f"
	probe.ComputeID()
	// A prefix resolves to the full ID, which the pipeline honours.
	resolved, err := ResolveFindingID([]Finding{probe}, probe.ID[:6])
	if err != nil {
		t.Fatal(err)
	}
	pipe := &Pipeline{Cfg: DefaultConfig(), Provider: fakeProvider{spec: spec}, Dir: t.TempDir(),
		DismissedIDs: map[string]bool{resolved.ID: true}}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("resolved dismissal did not suppress: %+v", res.Findings)
	}
}
