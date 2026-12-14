package review

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestDetectPRTargetIssueComment(t *testing.T) {
	dir := t.TempDir()
	ev := filepath.Join(dir, "event.json")
	if err := os.WriteFile(ev, []byte(`{"issue":{"number":42,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/42"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_PATH", ev)
	t.Setenv("GITHUB_TOKEN", "tok")
	target, err := DetectPRTarget()
	if err != nil {
		t.Fatal(err)
	}
	if target.Number != 42 {
		t.Fatalf("number = %d, want 42", target.Number)
	}
}

func TestDetectPRTargetIssueNotPR(t *testing.T) {
	dir := t.TempDir()
	ev := filepath.Join(dir, "event.json")
	if err := os.WriteFile(ev, []byte(`{"issue":{"number":7}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "o/r")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	t.Setenv("GITHUB_EVENT_PATH", ev)
	t.Setenv("GITHUB_TOKEN", "tok")
	if _, err := DetectPRTarget(); err == nil {
		t.Fatal("plain issue event must not detect a PR target")
	}
}

func TestFetchBaseSHA(t *testing.T) {
	sha := "0123456789abcdef0123456789abcdef01234567"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/o/r/pulls/42" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"base":{"sha":%q}}`, sha)
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 42, APIBase: srv.URL, Token: "tok"}}
	got, err := p.FetchBaseSHA(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != sha {
		t.Fatalf("sha = %q, want %q", got, sha)
	}
}

func TestFetchBaseSHARejectsBadSHA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"base":{"sha":"--output=/tmp/x"}}`)
	}))
	defer srv.Close()
	p := &PRPoster{Target: PRTarget{Platform: "github", Repo: "o/r", Number: 42, APIBase: srv.URL, Token: "tok"}}
	if _, err := p.FetchBaseSHA(context.Background()); err == nil {
		t.Fatal("invalid base SHA must be rejected")
	}
}
