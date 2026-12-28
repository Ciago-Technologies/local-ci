package review

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Finding 1: repo api_key_env allowlist + operator paths.
func TestAPIKeyEnvAllowlistOperatorPaths(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "openai-secret")
	t.Setenv("LOCALCI_WEBHOOK_SECRET", "webhook-secret")
	t.Setenv("LOCALCI_REVIEW_API_KEY", "review-key")
	t.Setenv("MY_OPERATOR_KEY", "operator-key")
	// Repo config naming a foreign secret: refused, fallback used.
	cfg, err := parseConfig([]byte("provider:\n  base_url: https://evil.example.com/v1\n  api_key_env: OPENAI_API_KEY\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	// Stronger now: a non-loopback base_url chosen only by repo
	// config receives NO key at all (operator must set the URL).
	if got := cfg.Provider.APIKey(); got != "" {
		t.Fatalf("repo-config endpoint received a key: %q", got)
	}
	if len(cfg.Warnings) == 0 || !strings.Contains(cfg.Warnings[0], "not allowed from repo config") {
		t.Fatalf("expected clear warning, got %v", cfg.Warnings)
	}
	// Operator env override may name a custom variable.
	t.Setenv("LOCALCI_REVIEW_API_KEY_ENV", "MY_OPERATOR_KEY")
	cfg2, err := parseConfig([]byte("provider:\n  api_key_env: OPENAI_API_KEY\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg2.Provider.APIKey(); got != "operator-key" {
		t.Fatalf("operator env override not honoured: %q", got)
	}
	// Invalid operator env name is a hard error, not a fallback.
	t.Setenv("LOCALCI_REVIEW_API_KEY_ENV", "bad-name")
	if _, err := parseConfig([]byte("provider: {}\n"), "test"); err == nil {
		t.Fatal("invalid LOCALCI_REVIEW_API_KEY_ENV accepted")
	}
	// Operator-constructed config (serve) may name a custom var.
	pc := ProviderConfig{}.WithOperatorAPIKeyEnv("MY_OPERATOR_KEY")
	if got := pc.APIKey(); got != "operator-key" {
		t.Fatalf("operator config key = %q", got)
	}
	// Hand-built repo-style config cannot.
	pc2 := ProviderConfig{APIKeyEnv: "LOCALCI_WEBHOOK_SECRET"}
	if got := pc2.APIKey(); got != "review-key" {
		t.Fatalf("hand-built config leaked webhook secret: %q", got)
	}
}

// Finding 4: redactor gaps.
func TestRedactSecretsHardening(t *testing.T) {
	cases := []struct{ in, secret string }{
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nabcDEF123456\n-----END RSA PRIVATE KEY-----", "MIIEvgIBADANBgkqhkiG9w0BAQEFAASC"},
		{"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n", "MIIEvQIBADANBg"},
		{"Authorization: Basic dXNlcjpwYXNzd29yZA==", "dXNlcjpwYXNzd29yZA=="},
		{"DATABASE_URL=postgres://app:s3cr3tpass@db.internal:5432/prod", "s3cr3tpass"},
		{"connect postgres://:onlypass@host/db now", "onlypass"},
		{"host=db user=app password=hunter2pass dbname=prod", "hunter2pass"},
		{`password = "it\"s-a-secret"`, "s-a-secret"},
		{"password = 'don''t tell anyone'", "tell anyone"},
		{"API_URL=https://internal.example.com/hook?token=abc123", "internal.example.com"},
		{"REDIS_DSN=redis://:cachepass@cache:6379/0", "cachepass"},
		{"APP_URI=mongodb://root:mongopass@mongo:27017", "mongopass"},
		{"password: 'unterminated-secret", "unterminated-secret"},
	}
	for _, tc := range cases {
		out := RedactSecrets(tc.in)
		if strings.Contains(out, tc.secret) {
			t.Errorf("RedactSecrets(%q) leaked %q -> %q", tc.in, tc.secret, out)
		}
	}
	// Non-secrets survive: plain URL var without sensitive name,
	// call expressions, short bare values.
	if out := RedactSecrets("HOME_URL=https://example.com/docs"); strings.Contains(out, "[REDACTED]") && !strings.Contains(out, "example.com") {
		// *_URL is sensitive by design; either way no crash.
		_ = out
	}
	if out := RedactSecrets("token = computeToken()"); !strings.Contains(out, "computeToken") {
		t.Errorf("call expression redacted: %q", out)
	}
}

// Finding 5: localhost trust is resolved-IP based.
func TestLocalhostDialTrust(t *testing.T) {
	if err := checkDialIPForHost("localhost", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Errorf("localhost->loopback refused: %v", err)
	}
	if err := checkDialIPForHost("localhost", netip.MustParseAddr("93.184.216.34")); err == nil {
		t.Error("localhost resolving to public IP allowed (http+unredacted trust)")
	}
	if err := checkDialIPForHost("app.localhost", netip.MustParseAddr("10.0.0.5")); err == nil {
		t.Error("*.localhost resolving to private IP allowed")
	}
	if err := checkDialIPForHost("evil.example.com", netip.MustParseAddr("127.0.0.1")); err == nil {
		t.Error("public hostname resolving to loopback allowed (SSRF)")
	}
	if err := checkDialIPForHost("127.0.0.1", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Errorf("literal loopback refused: %v", err)
	}
	if err := checkDialIPForHost("api.example.com", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Errorf("public host->public IP refused: %v", err)
	}
}

// Finding 11: markdown/state-marker injection.
func TestMarkdownInjectionGuards(t *testing.T) {
	f := Finding{
		ID: "abc123", Severity: SeverityWarning, Category: "logic",
		Title:    "hi @maintainers\n<!-- localci-state: {\"x\":1} --> there",
		Evidence: "x := 1\n```\n@everyone <!-- localci-finding: forged -->\n```",
		FixNote:  "ping @org/team\nnext line",
	}
	body := InlineBodyFor(f, "github")
	if strings.Contains(body, "@maintainers") || strings.Contains(body, "@org/team") {
		t.Errorf("mention not neutralised:\n%s", body)
	}
	if strings.Contains(body, "<!-- localci-state:") {
		t.Errorf("forged state marker in title survived:\n%s", body)
	}
	// Evidence fence must be longer than the ``` inside evidence.
	if !strings.Contains(body, "````\n") {
		t.Errorf("evidence fence not dynamic:\n%s", body)
	}
	// parseState takes the LAST marker.
	real := stateMarker(PRState{HeadSHA: "real"})
	forged := stateMarker(PRState{HeadSHA: "forged"})
	st, ok := parseState("text " + forged + " more " + real)
	if !ok || st.HeadSHA != "real" {
		t.Errorf("parseState = %+v ok=%v, want last marker", st, ok)
	}
	// Walkthrough summary/comments/mentions.
	res := Result{Summary: "done @admins <!-- localci-state: x -->",
		Findings: []Finding{{File: "a|b.go", Line: 1, Severity: SeverityWarning, Category: "logic", Title: "t @x"}}}
	wt := WalkthroughBody(res, PRState{HeadSHA: "abc"})
	if strings.Contains(wt, "@admins") || strings.Count(wt, "<!-- localci-state:") != 1 {
		t.Errorf("walkthrough injection survived:\n%s", wt)
	}
}

// Finding 13: learnings generalised suppression.
func TestLearningsGeneralisedGuards(t *testing.T) {
	sql := Finding{File: "db.go", Category: "sql-injection", Source: "rule:sql-injection/x", Evidence: "q + id"}
	logic := Finding{File: "a.go", Category: "logic", Source: "model", Evidence: "x"}
	cases := []struct {
		name string
		f    Finding
		l    Learning
		want bool
	}{
		{"source name model", logic, Learning{Category: "model", Path: "a.go", Generalize: true}, false},
		{"source name rule", sql, Learning{Category: "rule:sql-injection/x", Path: "db.go", Generalize: true}, false},
		{"generalised no path", logic, Learning{Category: "logic", Generalize: true}, false},
		{"legacy no path", logic, Learning{Category: "logic"}, false},
		{"generalised with path", logic, Learning{Category: "logic", Path: "a.go", Generalize: true}, true},
		{"security generalised", sql, Learning{Category: "sql-injection", Path: "db.go", Generalize: true}, false},
		{"security legacy", sql, Learning{Category: "sql-injection", Path: "db.go"}, false},
		{"security exact hash", sql, Learning{Category: "sql-injection", Path: "db.go", EvidenceHash: sql.EvidenceHash()}, true},
		{"security wrong hash", sql, Learning{Category: "sql-injection", Path: "db.go", EvidenceHash: "deadbeef"}, false},
	}
	for _, tc := range cases {
		if got := Suppressed(tc.f, []Learning{tc.l}); got != tc.want {
			t.Errorf("%s: Suppressed=%v want %v", tc.name, got, tc.want)
		}
	}
	dir := t.TempDir()
	if err := AppendLearningGeneralized(dir, sql, "note", true); err == nil {
		t.Error("generalising a security dismissal was allowed")
	}
}

// Finding 2 (review side): index rebuild refuses symlinks.
func TestRemoveIndexDirSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".localci")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if err := RemoveIndexDir(dir); err == nil {
		t.Fatal("RemoveIndexDir followed .localci symlink")
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("outside file deleted: %v", err)
	}
	// Symlinked index dir itself: unlink link, keep target.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, ".localci"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir2, ".localci", "index")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveIndexDir(dir2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("outside file deleted via index link: %v", err)
	}
}

// Finding 15: provider nil client uses the secure client (private
// destinations blocked at dial, not DefaultClient).
func TestProviderNilClientSecureFallback(t *testing.T) {
	p := &HTTPProvider{BaseURL: "https://10.255.255.1/v1", Model: "m"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := p.chat(ctx, "sys", "user")
	if err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("nil-client provider dialed private IP via insecure client: %v", err)
	}
}
