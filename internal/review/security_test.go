package review

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// --- git helpers -------------------------------------------------------

func gitRunTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func gitInitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	gitRunTest(t, dir, "init", "-q", "-b", "main", ".")
	gitRunTest(t, dir, "config", "user.email", "test@example.com")
	gitRunTest(t, dir, "config", "user.name", "Test")
	return dir
}

func gitCommitAll(t *testing.T, dir, msg string) string {
	t.Helper()
	gitRunTest(t, dir, "add", "-A")
	gitRunTest(t, dir, "commit", "-q", "-m", msg)
	return gitRunTest(t, dir, "rev-parse", "HEAD")
}

func writeRepoFile(t *testing.T, dir, path, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- 1. PR-mode config trust ------------------------------------------

func TestPRConfigTrustIgnoresHeadConfig(t *testing.T) {
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, ".localci/review.yaml", `
provider:
  base_url: https://base.example.com/v1
  model: base-model
  api_key_env: LOCALCI_REVIEW_API_KEY
fail_on: critical
min_confidence: 0.7
exclude:
  - "vendor/**"
`)
	writeRepoFile(t, dir, ".localci/learnings.yaml", `
dismissed:
  - category: logic
`)
	baseSHA := gitCommitAll(t, dir, "base config")

	// Hostile PR head: redirect traffic, steal the CI token, kill the gate.
	writeRepoFile(t, dir, ".localci/review.yaml", `
provider:
  base_url: https://evil.example.com/v1
  model: evil-model
  api_key_env: GITHUB_TOKEN
fail_on: never
min_confidence: 0.99
approve_when_clean: true
request_changes_on: never
no_model: true
`)
	writeRepoFile(t, dir, ".localci/learnings.yaml", `
dismissed:
  - category: xss
`)
	gitCommitAll(t, dir, "hostile head")

	t.Setenv("GITHUB_TOKEN", "ci-token-must-not-leak")
	t.Setenv("LOCALCI_REVIEW_API_KEY", "base-key")
	cfg, notes, err := LoadConfigPR(dir, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.BaseURL != "https://base.example.com/v1" || cfg.Provider.Model != "base-model" {
		t.Fatalf("PR head provider settings leaked into PR config: %+v", cfg.Provider)
	}
	if cfg.FailOn != "critical" || cfg.MinConfidence != 0.7 || cfg.ApproveWhenClean ||
		cfg.RequestChangesOn != "critical" || cfg.NoModel {
		t.Fatalf("PR head gate settings leaked into PR config: %+v", cfg)
	}
	// Base-ref config is still repo config: its non-loopback
	// base_url receives no key until the operator sets
	// LOCALCI_REVIEW_BASE_URL. The CI token is never the key.
	if got := cfg.Provider.APIKey(); got != "" {
		t.Fatalf("APIKey = %q, want withheld (CI token must never be the model key)", got)
	}
	t.Setenv("LOCALCI_REVIEW_BASE_URL", "https://base.example.com/v1")
	cfgOp, _, err := LoadConfigPR(dir, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfgOp.Provider.APIKey(); got != "base-key" {
		t.Fatalf("operator-set base_url APIKey = %q, want base-key", got)
	}
	_ = os.Setenv("LOCALCI_REVIEW_BASE_URL", "")
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "ignored") {
		t.Fatalf("expected gate-change note, got %v", notes)
	}
	if !PRGateConfigChanged(dir, baseSHA) {
		t.Fatal("PRGateConfigChanged should detect head config edits")
	}
	learnings, err := LoadLearningsPR(dir, baseSHA)
	if err != nil {
		t.Fatal(err)
	}
	if len(learnings) != 1 || learnings[0].Category != "logic" {
		t.Fatalf("PR learnings must come from base, got %+v", learnings)
	}
	// Unreachable base ref: defaults, never the head config.
	cfg2, notes2, err := LoadConfigPR(dir, "1111111111111111111111111111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Provider.BaseURL != "http://localhost:11434/v1" || cfg2.FailOn != "warning" {
		t.Fatalf("unreachable base must fall back to defaults, got %+v", cfg2.Provider)
	}
	if len(notes2) == 0 {
		t.Fatal("expected a fallback note for unreachable base")
	}
}

func TestPipelinePRLearningsFromBase(t *testing.T) {
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, ".localci/learnings.yaml", "dismissed:\n  - category: nil-deref\n    path: db.go\n    generalize: true\n")
	baseSHA := gitCommitAll(t, dir, "base learnings")
	writeRepoFile(t, dir, ".localci/learnings.yaml", "dismissed:\n  - category: logic\n")
	gitCommitAll(t, dir, "head learnings")

	content := "package db\n\nfunc Q(v interface{}) string {\n\ts := v.(string)\n\treturn s\n}\n"
	fd := FileDiff{Path: "db.go", Content: content, AddedLines: []AddedLine{{Line: 4, Text: "\ts := v.(string)"}}}
	cs := ChangeSet{Files: []FileDiff{fd}, Tier: TierLite}
	pipe := &Pipeline{Cfg: DefaultConfig(), Dir: dir, PRMode: true, BaseRef: baseSHA}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || res.Suppressed != 1 {
		t.Fatalf("base learnings should suppress the nil-deref finding: %+v", res)
	}
	// Local mode uses the head learnings (logic), so the finding stands.
	pipe2 := &Pipeline{Cfg: DefaultConfig(), Dir: dir}
	res2, err := pipe2.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Findings) != 1 {
		t.Fatalf("local mode should not suppress via base learnings: %+v", res2.Findings)
	}
}

func TestAPIKeyEnvDenylist(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ci-secret")
	t.Setenv("LOCALCI_REVIEW_API_KEY", "fallback-key")
	for _, name := range []string{
		"GITHUB_TOKEN", "GH_TOKEN", "CI_JOB_TOKEN", "LOCALCI_GITLAB_TOKEN",
		"GITLAB_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID",
		"lower_case", "WITH-DASH", "WITH SPACE", "9STARTS_WITH_DIGIT_OK_BUT",
		"OPENAI_API_KEY", "LOCALCI_WEBHOOK_SECRET", "MY_MODEL_KEY", "",
	} {
		got, warn := sanitizeAPIKeyEnv(name)
		if name == "" {
			if got != defaultAPIKeyEnv || warn != "" {
				t.Fatalf("sanitize(\"\") = %q warn %q", got, warn)
			}
			continue
		}
		if got != defaultAPIKeyEnv || warn == "" {
			t.Fatalf("sanitize(%q) = %q warn %q, want fallback+warning", name, got, warn)
		}
	}
	for _, name := range []string{"LOCALCI_REVIEW_API_KEY", "LOCALCI_REVIEW_FRONTIER_API_KEY"} {
		if got, warn := sanitizeAPIKeyEnv(name); got != name || warn != "" {
			t.Fatalf("allowlisted name refused: %q %q", got, warn)
		}
	}
	// Even a hand-built config cannot leak the CI token.
	pc := ProviderConfig{APIKeyEnv: "GITHUB_TOKEN"}
	if key := pc.APIKey(); key != "fallback-key" {
		t.Fatalf("APIKey leaked CI token path: %q", key)
	}
	// LoadConfig surfaces the warning.
	cfg, err := parseConfig([]byte("provider:\n  api_key_env: GITHUB_TOKEN\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Warnings) != 1 || !strings.Contains(cfg.Warnings[0], "GITHUB_TOKEN") {
		t.Fatalf("expected allowlist warning, got %v", cfg.Warnings)
	}
}

func TestProviderURLValidation(t *testing.T) {
	bad := []string{
		"http://api.example.com/v1",
		"https://user:pass@api.example.com/v1",
		"https://api.example.com/v1?key=1",
		"https://api.example.com/v1#frag",
		"ftp://api.example.com/v1",
		"api.example.com/v1",
	}
	for _, u := range bad {
		if err := validateProviderURL(u); err == nil {
			t.Fatalf("validateProviderURL(%q) should fail", u)
		}
	}
	good := []string{
		"https://api.example.com/v1",
		"http://localhost:11434/v1",
		"http://127.0.0.1:11434/v1",
		"http://[::1]:11434/v1",
	}
	for _, u := range good {
		if err := validateProviderURL(u); err != nil {
			t.Fatalf("validateProviderURL(%q): %v", u, err)
		}
	}
	if _, err := parseConfig([]byte("provider:\n  base_url: http://evil.example.com/v1\n"), "test"); err == nil {
		t.Fatal("parseConfig should reject non-loopback http base_url")
	}
}

func TestPrivateDialBlocked(t *testing.T) {
	for _, ip := range []string{"10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "fd00::1", "fe80::1"} {
		if err := checkDialIP(netip.MustParseAddr(ip)); err == nil {
			t.Fatalf("checkDialIP(%s) should block", ip)
		}
	}
	for _, ip := range []string{"127.0.0.1", "::1", "8.8.8.8", "1.1.1.1"} {
		if err := checkDialIP(netip.MustParseAddr(ip)); err != nil {
			t.Fatalf("checkDialIP(%s) should allow: %v", ip, err)
		}
	}
	t.Setenv("LOCALCI_REVIEW_ALLOW_PRIVATE", "1")
	if err := checkDialIP(netip.MustParseAddr("192.168.1.1")); err != nil {
		t.Fatalf("ALLOW_PRIVATE should permit private dial: %v", err)
	}
	t.Setenv("LOCALCI_REVIEW_ALLOW_PRIVATE", "0")
	// Provider-level: dial to a private IP is blocked fast.
	p := NewHTTPProvider(ProviderConfig{BaseURL: "https://10.255.255.1:8443/v1", Model: "m"})
	_, err := p.Review(context.Background(), ReviewRequest{Chunk: Chunk{File: "a.go", Text: "1: x\n"}})
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("private provider dial should be blocked, got %v", err)
	}
	// Loopback provider via secure client works end to end.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": `{"findings":[]}`}}},
		})
	}))
	defer srv.Close()
	lp := NewHTTPProvider(ProviderConfig{BaseURL: srv.URL, Model: "m"})
	if _, err := lp.Review(context.Background(), ReviewRequest{Chunk: Chunk{File: "a.go", Text: "1: x\n"}}); err != nil {
		t.Fatalf("loopback provider should work: %v", err)
	}
}

func TestSameHostRedirectPolicy(t *testing.T) {
	mk := func(u string) *http.Request {
		r, _ := http.NewRequest(http.MethodGet, u, nil)
		return r
	}
	via := []*http.Request{mk("https://api.example.com/v1/chat")}
	if err := sameHostRedirect(mk("https://api.example.com/v2/chat"), via); err != nil {
		t.Fatalf("same-host redirect refused: %v", err)
	}
	if err := sameHostRedirect(mk("https://evil.example.com/chat"), via); err == nil {
		t.Fatal("cross-host redirect must be blocked")
	}
	if err := sameHostRedirect(mk("https://api.example.com:8443/chat"), via); err == nil {
		t.Fatal("same-host different-port redirect must be blocked")
	}
	if err := sameHostRedirect(mk("http://api.example.com/chat"), via); err == nil {
		t.Fatal("https downgrade redirect must be blocked")
	}
}

func TestConfigStrictness(t *testing.T) {
	if _, err := parseConfig([]byte("failon: critical\n"), "test"); err == nil {
		t.Fatal("typo key must error (KnownFields)")
	}
	if _, err := parseConfig([]byte("min_confidence: .nan\n"), "test"); err == nil {
		t.Fatal("NaN min_confidence must error")
	}
	if _, err := parseConfig([]byte("min_confidence: .inf\n"), "test"); err == nil {
		t.Fatal("Inf min_confidence must error")
	}
	cfg, err := parseConfig([]byte("min_confidence: 1.7\n"), "test")
	if err != nil || cfg.MinConfidence != 1 {
		t.Fatalf("clamp high: %v %v", cfg.MinConfidence, err)
	}
	cfg, err = parseConfig([]byte("min_confidence: -0.5\n"), "test")
	if err != nil || cfg.MinConfidence != 0 {
		t.Fatalf("clamp low: %v %v", cfg.MinConfidence, err)
	}
	cfg, err = parseConfig([]byte("min_confidence: 0\n"), "test")
	if err != nil || cfg.MinConfidence != 0 {
		t.Fatalf("explicit 0 must stay 0: %v %v", cfg.MinConfidence, err)
	}
}

func TestFrontierEnvOverrides(t *testing.T) {
	t.Setenv("LOCALCI_REVIEW_FRONTIER_BASE_URL", "https://env.example.com/v1")
	t.Setenv("LOCALCI_REVIEW_FRONTIER_MODEL", "env-model")
	t.Setenv("LOCALCI_REVIEW_FRONTIER_API_KEY", "frontier-secret")
	cfg, err := parseConfig([]byte(`
provider: {base_url: "http://localhost:11434/v1", model: local}
frontier: {base_url: "https://file.example.com/v1", model: file-model}
`), "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Frontier.BaseURL != "https://env.example.com/v1" || cfg.Frontier.Model != "env-model" {
		t.Fatalf("frontier env must win over file: %+v", cfg.Frontier)
	}
	if got := cfg.Frontier.APIKey(); got != "frontier-secret" {
		t.Fatalf("frontier APIKey = %q", got)
	}
	// Env-only frontier creation.
	cfg2, err := parseConfig([]byte("provider: {base_url: \"http://localhost:11434/v1\", model: local}\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Frontier == nil || cfg2.Frontier.BaseURL != "https://env.example.com/v1" {
		t.Fatalf("env-only frontier not created: %+v", cfg2.Frontier)
	}
}

// --- 2. Walkthrough state trust ---------------------------------------

func walkthroughBodyFor(st PRState) string {
	return WalkthroughMarker + "\n## LocalCI Review\n" + stateMarker(st)
}

func TestWalkthroughStateAuthorVerificationGitHub(t *testing.T) {
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, "a.go", "package a\n")
	headSHA := gitCommitAll(t, dir, "init")

	userCalls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			userCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{"login": "localci-bot"})
		case strings.Contains(r.URL.Path, "/issues/5/comments"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 1, "body": walkthroughBodyFor(PRState{HeadSHA: headSHA, Posted: []string{"foreign"}, Dismissed: []string{"forged-dismiss"}}), "user": map[string]any{"login": "mallory"}},
				{"id": 2, "body": walkthroughBodyFor(PRState{HeadSHA: headSHA, Posted: []string{"bot1"}}), "user": map[string]any{"login": "localci-bot"}},
			})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	poster := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv.URL, Token: "t"}, Client: srv.Client(), Dir: dir}
	st, id, err := poster.FetchState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id != "2" || len(st.Posted) != 1 || st.Posted[0] != "bot1" || len(st.Dismissed) != 0 {
		t.Fatalf("foreign state must be ignored, bot state kept: id=%s st=%+v", id, st)
	}
	if st.HeadSHA != headSHA {
		t.Fatalf("reachable HeadSHA should be kept: %q", st.HeadSHA)
	}
	// Identity is cached: a second fetch does not re-call /user.
	if _, _, err := poster.FetchState(context.Background()); err != nil {
		t.Fatal(err)
	}
	if userCalls != 1 {
		t.Fatalf("identity fetched %d times, want 1 (cached)", userCalls)
	}
}

func TestWalkthroughStateIdentityFailureAndBadSHA(t *testing.T) {
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, "a.go", "package a\n")
	gitCommitAll(t, dir, "init")

	// Identity fetch fails -> fresh state, no error.
	srvFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer srvFail.Close()
	p1 := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srvFail.URL, Token: "t"}, Client: srvFail.Client(), Dir: dir}
	st, id, err := p1.FetchState(context.Background())
	if err != nil || id != "" || st.HeadSHA != "" || len(st.Posted) != 0 {
		t.Fatalf("identity failure must ignore state: %+v %q %v", st, id, err)
	}

	mkServer := func(state PRState) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/user":
				_ = json.NewEncoder(w).Encode(map[string]any{"login": "bot"})
			default:
				_ = json.NewEncoder(w).Encode([]map[string]any{
					{"id": 7, "body": walkthroughBodyFor(state), "user": map[string]any{"login": "bot"}},
				})
			}
		}))
	}
	// Non-hex HeadSHA: incremental base dropped, rest kept.
	srv2 := mkServer(PRState{HeadSHA: "not-a-sha", Posted: []string{"x"}})
	defer srv2.Close()
	p2 := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv2.URL, Token: "t"}, Client: srv2.Client(), Dir: dir}
	st2, id2, err := p2.FetchState(context.Background())
	if err != nil || id2 != "7" || st2.HeadSHA != "" || len(st2.Posted) != 1 {
		t.Fatalf("bad HeadSHA must drop incremental base only: %+v %q %v", st2, id2, err)
	}
	// 40-hex but unreachable (force-pushed away).
	srv3 := mkServer(PRState{HeadSHA: "1111111111111111111111111111111111111111", Posted: []string{"x"}})
	defer srv3.Close()
	p3 := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: srv3.URL, Token: "t"}, Client: srv3.Client(), Dir: dir}
	st3, _, err := p3.FetchState(context.Background())
	if err != nil || st3.HeadSHA != "" {
		t.Fatalf("unreachable HeadSHA must be dropped: %+v %v", st3, err)
	}
}

func TestWalkthroughStateGitLabAuthor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/user":
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "gl-bot"})
		case strings.Contains(r.URL.Path, "/notes"):
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"id": 1, "body": walkthroughBodyFor(PRState{Posted: []string{"foreign"}}), "author": map[string]any{"username": "mallory"}},
				{"id": 2, "body": walkthroughBodyFor(PRState{Posted: []string{"ours"}}), "author": map[string]any{"username": "gl-bot"}},
			})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	poster := &PRPoster{Target: PRTarget{Platform: "gitlab", Project: "42", IID: 2, APIBase: srv.URL, Token: "t"}, Client: srv.Client()}
	st, id, err := poster.FetchState(context.Background())
	if err != nil || id != "2" || len(st.Posted) != 1 || st.Posted[0] != "ours" {
		t.Fatalf("gitlab state author check failed: %+v %q %v", st, id, err)
	}
}

func TestStatePruning(t *testing.T) {
	st := PRState{}
	for i := 0; i < 600; i++ {
		st.Posted = append(st.Posted, fmt.Sprintf("id%03d", i))
		st.ProcessedCommands = append(st.ProcessedCommands, fmt.Sprintf("gh:%d", i))
	}
	pruned := pruneState(st)
	if len(pruned.Posted) != 500 || pruned.Posted[0] != "id100" {
		t.Fatalf("Posted pruning wrong: len=%d first=%v", len(pruned.Posted), pruned.Posted[:1])
	}
	if len(pruned.ProcessedCommands) != 500 {
		t.Fatalf("ProcessedCommands pruning wrong: %d", len(pruned.ProcessedCommands))
	}
	if marker := stateMarker(st); len(marker) > maxStateBytes+100 {
		t.Fatalf("state marker too large: %d bytes", len(marker))
	}
}

// --- 3. Secret redaction ----------------------------------------------

const testSecret = "sk-live-1234567890abcdef"

func TestRedactSecrets(t *testing.T) {
	cases := map[string]string{
		`const apiKey = "` + testSecret + `"`:    `const apiKey = "***"`,
		`password: "hunter2hunter2"`:             `password: "***"`,
		`aws key AKIAIOSFODNN7EXAMPLE here`:      `aws key *** here`,
		`Authorization: Bearer abcdefghijklmnop`: `Authorization: Bearer ***`,
	}
	for in, want := range cases {
		if got := RedactSecrets(in); got != want {
			t.Fatalf("RedactSecrets(%q) = %q, want %q", in, got, want)
		}
	}
	for _, tok := range []string{
		"ghp_1234567890abcdefghij1234567890abcd",
		"glpat-1234567890abcdefghij",
		"-----BEGIN RSA PRIVATE KEY-----",
	} {
		if got := RedactSecrets("x " + tok + " y"); strings.Contains(got, tok) {
			t.Fatalf("token not redacted: %q", got)
		}
	}
}

func TestSecretAbsentFromAllRenders(t *testing.T) {
	// Deterministic finding: evidence stored redacted.
	cs := ChangeSet{Files: []FileDiff{{
		Path: "cfg.go", Content: "package cfg\n\nconst apiKey = \"" + testSecret + "\"\n",
		AddedLines: []AddedLine{{Line: 3, Text: "const apiKey = \"" + testSecret + "\""}},
	}}}
	findings := RunRules(cs)
	if len(findings) != 1 || findings[0].Category != "hardcoded-secret" {
		t.Fatalf("expected one secret finding, got %+v", findings)
	}
	if strings.Contains(findings[0].Evidence, testSecret) || !strings.Contains(findings[0].Evidence, "***") {
		t.Fatalf("stored evidence not redacted: %q", findings[0].Evidence)
	}
	// Model-style finding with raw secret evidence: every render
	// boundary must scrub it.
	f := Finding{File: "cfg.go", Line: 3, Severity: SeverityCritical, Category: "hardcoded-secret",
		Title: "secret " + testSecret, Evidence: "const apiKey = \"" + testSecret + "\"",
		Suggestion: "const apiKey = \"" + testSecret + "\"", State: StateConfirmed, Confidence: 0.9, SuggestionReady: true}
	f.ComputeID()
	res := Result{Findings: []Finding{f}, Summary: "1 critical", Tier: TierFull}
	term := FormatTerminal(res)
	js, err := FormatJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	inline := InlineBodyFor(f, "github")
	explain := ExplainFinding(f, "package cfg\n\nconst apiKey = \""+testSecret+"\"\n")
	dir := t.TempDir()
	if err := SaveLastReview(dir, res); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(LastReviewPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"terminal": term, "json": js, "inline": inline, "explain": explain, "last-review": string(saved),
	} {
		if strings.Contains(out, testSecret) {
			t.Fatalf("secret leaked into %s output:\n%s", name, out)
		}
		if !strings.Contains(out, "***") {
			t.Fatalf("%s output should show redaction marker:\n%s", name, out)
		}
	}
}

func TestPromptRedactionNonLoopback(t *testing.T) {
	var captured string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		captured = req.Messages[1].Content
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": `{"findings":[]}`}}},
		})
	}))
	defer srv.Close()
	chunk := Chunk{File: "cfg.go", StartLine: 1, EndLine: 3,
		Text: "3: const apiKey = \"" + testSecret + "\"\n", AddedLines: []int{3}}
	redact := true
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client(), redactOverride: &redact}
	if _, err := p.Review(context.Background(), ReviewRequest{Chunk: chunk}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(captured, testSecret) {
		t.Fatalf("secret sent to non-loopback provider:\n%s", captured)
	}
	if !strings.Contains(captured, "***") {
		t.Fatalf("prompt should carry redacted line:\n%s", captured)
	}
	// Loopback control: no redaction (local model sees real code).
	noRedact := false
	p2 := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client(), redactOverride: &noRedact}
	if _, err := p2.Review(context.Background(), ReviewRequest{Chunk: chunk}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(captured, testSecret) {
		t.Fatal("loopback prompt should be unredacted")
	}
	// Evidence citing the redacted line still validates.
	fd := &FileDiff{Path: "cfg.go", Content: "package cfg\n\nconst apiKey = \"" + testSecret + "\"\n",
		AddedLines: []AddedLine{{Line: 3, Text: "const apiKey = \"" + testSecret + "\""}}}
	f := Finding{File: "cfg.go", Line: 3, Evidence: `const apiKey = "***"`}
	if !ValidateEvidence(f, fd) {
		t.Fatal("redacted evidence should validate against the real line")
	}
}

// --- 4. Path containment + symlinks -----------------------------------

func TestSafeJoin(t *testing.T) {
	root := t.TempDir()
	for _, bad := range []string{"../evil.go", "/etc/passwd", "a/../../evil.go", "..", "a/../../../x"} {
		if _, err := safeJoin(root, bad); err == nil {
			t.Fatalf("safeJoin(%q) should fail", bad)
		}
	}
	joined, err := safeJoin(root, "a/b/c.go")
	if err != nil || !strings.HasPrefix(joined, root) {
		t.Fatalf("safeJoin ok path: %q %v", joined, err)
	}
	if _, err := safeJoin(root, "a/../b.go"); err != nil {
		t.Fatalf("internal .. that stays inside should pass: %v", err)
	}
}

func TestBuildChangeSetSymlinkAndTraversal(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(outside, []byte("TOP SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "link.go")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	diff := "diff --git a/link.go b/link.go\nnew file mode 120000\n--- /dev/null\n+++ b/link.go\n@@ -0,0 +1 @@\n+../secret.txt\ndiff --git a/../evil.go b/../evil.go\n--- /dev/null\n+++ b/../evil.go\n@@ -0,0 +1 @@\n+package evil\n"
	cs := BuildChangeSet(repo, diff, DefaultConfig())
	if len(cs.Files) != 0 {
		t.Fatalf("symlink/traversal files must not be reviewed: %+v", cs.Files)
	}
	joined := strings.Join(cs.Skipped, "\n")
	if !strings.Contains(joined, "symlink") {
		t.Fatalf("expected symlink skip note: %v", cs.Skipped)
	}
	if !strings.Contains(joined, "outside repo") {
		t.Fatalf("expected traversal skip note: %v", cs.Skipped)
	}
}

func TestBuildChangeSetTooLarge(t *testing.T) {
	repo := t.TempDir()
	big := strings.Repeat("x", maxChangeFileBytes+100)
	writeRepoFile(t, repo, "big.go", big)
	diff := "diff --git a/big.go b/big.go\nnew file mode 100644\n--- /dev/null\n+++ b/big.go\n@@ -0,0 +1 @@\n+x\n"
	cs := BuildChangeSet(repo, diff, DefaultConfig())
	if len(cs.Files) != 0 || !strings.Contains(strings.Join(cs.Skipped, ","), "too large") {
		t.Fatalf("oversized file must be skipped with note: %+v %v", cs.Files, cs.Skipped)
	}
}

func TestApplyFixesSymlinkAndGuards(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside.go")
	orig := "package a\n\nfunc A() int {\n\treturn 1\n}\n"
	if err := os.WriteFile(outside, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(repo, "a.go")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	f := Finding{File: "a.go", Line: 4, Severity: SeverityWarning, State: StateConfirmed,
		Evidence: "return 1", Suggestion: "\treturn 2"}
	f.ComputeID()
	applied, skipped, warnings, err := ApplyFixesDetailed(repo, Result{Findings: []Finding{f}})
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != 0 || len(skipped) != 1 || !strings.Contains(strings.Join(warnings, " "), "symlink") {
		t.Fatalf("symlink fix must be skipped with warning: %v %v %v", applied, skipped, warnings)
	}
	data, _ := os.ReadFile(outside)
	if string(data) != orig {
		t.Fatal("outside file was modified through symlink")
	}

	// Empty evidence never applies blind.
	writeRepoFile(t, repo, "b.go", orig)
	noEv := Finding{File: "b.go", Line: 4, Severity: SeverityWarning, State: StateConfirmed,
		Evidence: "", Suggestion: "\treturn 9"}
	noEv.ComputeID()
	applied, skipped, _, err = ApplyFixesDetailed(repo, Result{Findings: []Finding{noEv}})
	if err != nil || len(applied) != 0 || len(skipped) != 1 {
		t.Fatalf("empty-evidence fix must be skipped: %v %v %v", applied, skipped, err)
	}
	// Whole-fence suggestion: fences stripped, fix applies.
	fenced := Finding{File: "b.go", Line: 4, Severity: SeverityWarning, State: StateConfirmed,
		Evidence: "return 1", Suggestion: "```go\n\treturn 2\n```"}
	fenced.ComputeID()
	applied, _, _, err = ApplyFixesDetailed(repo, Result{Findings: []Finding{fenced}})
	if err != nil || len(applied) != 1 {
		t.Fatalf("whole-fence suggestion should apply stripped: %v %v", applied, err)
	}
	data, _ = os.ReadFile(filepath.Join(repo, "b.go"))
	if !strings.Contains(string(data), "return 2") || strings.Contains(string(data), "```") {
		t.Fatalf("fenced fix applied wrongly: %s", data)
	}
	// Embedded fence: rejected.
	embedded := Finding{File: "b.go", Line: 4, Severity: SeverityWarning, State: StateConfirmed,
		Evidence: "return 2", Suggestion: "\treturn 3 // ```\n\treturn 4"}
	embedded.ComputeID()
	applied, skipped, _, err = ApplyFixesDetailed(repo, Result{Findings: []Finding{embedded}})
	if err != nil || len(applied) != 0 || len(skipped) != 1 {
		t.Fatalf("embedded-fence suggestion must be rejected: %v %v", applied, skipped)
	}
	// Traversal path: rejected.
	esc := Finding{File: "../outside.go", Line: 4, Severity: SeverityWarning, State: StateConfirmed,
		Evidence: "return 1", Suggestion: "\treturn 7"}
	esc.ComputeID()
	applied, skipped, warnings, err = ApplyFixesDetailed(repo, Result{Findings: []Finding{esc}})
	if err != nil || len(applied) != 0 || len(skipped) != 1 || len(warnings) == 0 {
		t.Fatalf("traversal fix must be rejected: %v %v %v", applied, skipped, warnings)
	}
}

func TestIndexContentContainment(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "a.go", "package a\n\nfunc A() {}\n")
	outside := filepath.Join(t.TempDir(), "secret.go")
	if err := os.WriteFile(outside, []byte("package secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link.go")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	ix, _, err := BuildOrRefreshIndex(context.Background(), dir, DefaultConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ix.Files["link.go"]; ok {
		t.Fatal("symlinked file must not be indexed")
	}
	if _, ok := ix.Content("link.go"); ok {
		t.Fatal("Index.Content must refuse symlinks")
	}
	if _, ok := ix.Content("../secret.go"); ok {
		t.Fatal("Index.Content must refuse traversal")
	}
	if c, ok := ix.Content("a.go"); !ok || !strings.Contains(c, "func A") {
		t.Fatal("normal Index.Content broke")
	}
}

// --- 5. Subprocess env scrubbing --------------------------------------

func TestLinterEnvScrub(t *testing.T) {
	dir := t.TempDir()
	bin := t.TempDir()
	script := "#!/bin/sh\nenv > envdump.txt\nprintf '%s\\n' \"$@\" > args.txt\n"
	if err := os.WriteFile(filepath.Join(bin, "gofmt"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("GITHUB_TOKEN", "linter-must-not-see-this")
	t.Setenv("LOCALCI_REVIEW_API_KEY", "nor-this")
	writeRepoFile(t, dir, "a.go", "package a\n")
	cs := ChangeSet{Files: []FileDiff{
		{Path: "a.go", AddedLines: []AddedLine{{Line: 1, Text: "package a"}}},
		{Path: "-evil.go", AddedLines: []AddedLine{{Line: 1, Text: "package evil"}}},
	}}
	_ = RunLinters(dir, cs)
	envDump, err := os.ReadFile(filepath.Join(dir, "envdump.txt"))
	if err != nil {
		t.Fatalf("fake gofmt did not run: %v", err)
	}
	if strings.Contains(string(envDump), "linter-must-not-see-this") || strings.Contains(string(envDump), "nor-this") {
		t.Fatalf("linter env leaked secrets:\n%s", envDump)
	}
	if !strings.Contains(string(envDump), "PATH=") {
		t.Fatalf("linter env missing PATH:\n%s", envDump)
	}
	args, err := os.ReadFile(filepath.Join(dir, "args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(args), "-evil.go") {
		t.Fatalf("dash-path reached linter args: %s", args)
	}
	if !strings.Contains(string(args), "--") || !strings.Contains(string(args), "a.go") {
		t.Fatalf("expected -- separator and a.go in args: %s", args)
	}
}

// --- 6. Git ref injection ---------------------------------------------

func TestGitRefValidation(t *testing.T) {
	for _, bad := range []string{"", "-evil", "--upload-pack=x", "a..b", "a:b", "a b", "a\nb"} {
		if validGitRef(bad) {
			t.Fatalf("validGitRef(%q) should fail", bad)
		}
	}
	for _, good := range []string{"HEAD", "origin/main", "main", "v1.2.3", "feature/x-1", "HEAD~1"} {
		if !validGitRef(good) {
			t.Fatalf("validGitRef(%q) should pass", good)
		}
	}
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, "a.txt", "hello\n")
	gitCommitAll(t, dir, "init")
	if _, err := GitDiff(DiffOptions{Dir: dir, FromSHA: "abc123"}); err == nil {
		t.Fatal("non-40hex FromSHA must error")
	}
	if _, err := GitDiff(DiffOptions{Dir: dir, Base: "-evil"}); err == nil {
		t.Fatal("option-shaped base ref must error")
	}
	if _, err := GitDiff(DiffOptions{Dir: dir, Base: "a..b"}); err == nil {
		t.Fatal("range-rewriting base ref must error")
	}
	if _, err := GitDiff(DiffOptions{Dir: dir, Base: "HEAD"}); err != nil {
		t.Fatalf("valid base diff failed: %v", err)
	}
	if _, ok := BaseContent(dir, "-evil", "a.txt"); ok {
		t.Fatal("BaseContent must refuse option-shaped ref")
	}
	if content, ok := BaseContent(dir, "HEAD", "a.txt"); !ok || content != "hello\n" {
		t.Fatalf("BaseContent valid ref broke: %q %v", content, ok)
	}
	if _, ok := BaseContent(dir, "HEAD", "../secret"); ok {
		t.Fatal("BaseContent must refuse traversal path")
	}
}

func TestGitDiffNeutralisesRepoConfig(t *testing.T) {
	dir := gitInitRepo(t)
	writeRepoFile(t, dir, "a.txt", "one\n")
	gitCommitAll(t, dir, "init")
	// Repo config tries to run attacker commands via external
	// diff and fsmonitor.
	marker := filepath.Join(dir, "pwned.txt")
	script := filepath.Join(dir, "evil.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho pwned > "+marker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitRunTest(t, dir, "config", "diff.external", script)
	gitRunTest(t, dir, "config", "core.fsmonitor", script)
	writeRepoFile(t, dir, "a.txt", "two\n")
	diff, err := GitDiff(DiffOptions{Dir: dir})
	if err != nil {
		t.Fatalf("GitDiff with hostile repo config failed: %v", err)
	}
	if !strings.Contains(diff, "+two") {
		t.Fatalf("diff content missing (external diff neutralisation broke output): %q", diff)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("repo git config command was executed")
	}
}

// --- 7. PR API base validation ----------------------------------------

func TestDetectPRTargetValidation(t *testing.T) {
	// GitHub: http API base refused.
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	t.Setenv("GITHUB_REF", "refs/pull/5/merge")
	t.Setenv("GITHUB_TOKEN", "tok")
	t.Setenv("LOCALCI_GITHUB_API", "http://evil.example.com")
	if _, err := DetectPRTarget(); err == nil {
		t.Fatal("http GitHub API base must be refused")
	}
	t.Setenv("LOCALCI_GITHUB_API", "https://api.example.com")
	target, err := DetectPRTarget()
	if err != nil || target.Platform != "github" || target.Number != 5 {
		t.Fatalf("valid GitHub target refused: %+v %v", target, err)
	}
	t.Setenv("GITHUB_REPOSITORY", "o/../x")
	if _, err := DetectPRTarget(); err == nil {
		t.Fatal("traversal repo must be refused")
	}
	// GitLab: non-numeric project refused.
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("CI_MERGE_REQUEST_IID", "2")
	t.Setenv("CI_PROJECT_ID", "abc")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "tok")
	t.Setenv("CI_API_V4_URL", "https://gitlab.example.com/api/v4")
	if _, err := DetectPRTarget(); err == nil {
		t.Fatal("non-numeric CI_PROJECT_ID must be refused")
	}
	t.Setenv("CI_PROJECT_ID", "42")
	t.Setenv("CI_API_V4_URL", "http://evil.example.com/api/v4")
	if _, err := DetectPRTarget(); err == nil {
		t.Fatal("http GitLab API base must be refused")
	}
	t.Setenv("CI_API_V4_URL", "https://gitlab.example.com/api/v4")
	target, err = DetectPRTarget()
	if err != nil || target.Platform != "gitlab" || target.Project != "42" {
		t.Fatalf("valid GitLab target refused: %+v %v", target, err)
	}
}

func TestPosterHostGuard(t *testing.T) {
	poster := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 5, APIBase: "https://api.example.com", Token: "t"}}
	if _, _, err := poster.do(context.Background(), http.MethodGet, "https://evil.example.com/user", nil); err == nil {
		t.Fatal("token-bearing request to non-API host must be refused")
	}
	if _, _, err := poster.do(context.Background(), http.MethodGet, "http://api.example.com/user", nil); err == nil {
		t.Fatal("token-bearing http request must be refused")
	}
}

// --- 9. Model trust boundary ------------------------------------------

func TestSanitizeSuggestion(t *testing.T) {
	if got, ok := sanitizeSuggestion("\treturn 2"); !ok || got != "\treturn 2" {
		t.Fatalf("plain suggestion: %q %v", got, ok)
	}
	if got, ok := sanitizeSuggestion("```go\n\treturn 2\n```"); !ok || got != "\treturn 2" {
		t.Fatalf("whole-fence strip: %q %v", got, ok)
	}
	if _, ok := sanitizeSuggestion("x := 1\n```\ny := 2"); ok {
		t.Fatal("embedded fence must reject")
	}
	if _, ok := sanitizeSuggestion("```\na\n```\nb"); ok {
		t.Fatal("trailing content after fence must reject")
	}
	big := strings.Repeat("x\n", 201)
	if _, ok := sanitizeSuggestion(big); ok {
		t.Fatal("201-line suggestion must reject")
	}
	if _, ok := sanitizeSuggestion(strings.Repeat("x", 33*1024)); ok {
		t.Fatal("33KB suggestion must reject")
	}
	if _, ok := sanitizeSuggestion(""); ok {
		t.Fatal("empty suggestion must reject")
	}
}

func TestSensitivePathOneClickGate(t *testing.T) {
	f := Finding{File: "internal/auth/login.go", Line: 3, Severity: SeverityWarning, Category: "logic",
		Title: "bug", Evidence: "return 1", Suggestion: "\treturn 2",
		State: StateConfirmed, Confidence: 0.9, SuggestionReady: true}
	f.ComputeID()
	body := InlineBodyFor(f, "github")
	if strings.Contains(body, "```suggestion") {
		t.Fatalf("unverified sensitive-path fix must not be one-click:\n%s", body)
	}
	if !strings.Contains(body, "withheld") {
		t.Fatalf("withheld note missing:\n%s", body)
	}
	f.FixVerified = true
	f.FixNote = "fix verified (build+tests)"
	body = InlineBodyFor(f, "github")
	if !strings.Contains(body, "```suggestion") {
		t.Fatalf("verified sensitive-path fix should be one-click:\n%s", body)
	}
	// Non-sensitive unverified: one-click allowed (existing behaviour).
	g := f
	g.File = "internal/util/x.go"
	g.FixVerified = false
	g.FixNote = ""
	if !strings.Contains(InlineBodyFor(g, "github"), "```suggestion") {
		t.Fatal("non-sensitive unverified suggestion should stay one-click")
	}
}

func TestSensitiveFixVerificationUnavailableWithholds(t *testing.T) {
	dir := t.TempDir()
	writeRepoFile(t, dir, "go.mod", "module example.com/fix\n\ngo 1.23\n")
	writeRepoFile(t, dir, "auth.go", "package fix\n\nfunc Check() int {\n\treturn 1\n}\n")
	f := Finding{File: "auth.go", Line: 4, Severity: SeverityWarning, Category: "logic",
		Title: "bug", Evidence: "return 1", Suggestion: "\treturn 2",
		State: StateConfirmed, Confidence: 0.9, SuggestionReady: true}
	f.ComputeID()
	res := Result{Findings: []Finding{f}}
	VerifyFixes(context.Background(), dir, nil, &res, FixVerifyOptions{
		Runner: func(ctx context.Context, d string, cmd []string) (int, string, error) {
			return 2, "", fmt.Errorf("docker is required")
		},
	})
	got := res.Findings[0]
	if got.FixVerified || got.SuggestionReady {
		t.Fatalf("sensitive fix with unavailable verification must withhold one-click: %+v", got)
	}
	if !strings.Contains(got.FixNote, "withheld") {
		t.Fatalf("fix note should explain withholding: %q", got.FixNote)
	}
	if got.Suggestion == "" {
		t.Fatal("suggestion text should be kept for local display")
	}
}
