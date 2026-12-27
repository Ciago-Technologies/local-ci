package serve

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Finding 12: per-project serialisation (different MRs of one
// project share a working copy) + pending cap.
func TestQueuePerProjectSerialAndCap(t *testing.T) {
	var mu sync.Mutex
	var order []string
	run := func(name string) func(ctx context.Context, job Job) error {
		return func(ctx context.Context, job Job) error {
			mu.Lock()
			order = append(order, name+":start")
			mu.Unlock()
			time.Sleep(40 * time.Millisecond)
			mu.Lock()
			order = append(order, name+":end")
			mu.Unlock()
			return nil
		}
	}
	q := NewQueue(4, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx)
	// Different MRs, same project: must serialise.
	q.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/p", MRIID: 1, Run: run("a")})
	q.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/p", MRIID: 2, Run: run("b")})
	// Different project: may run in parallel.
	q.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/q", MRIID: 1, Run: run("c")})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(order) == 6
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	idx := func(s string) int {
		for i, o := range order {
			if o == s {
				return i
			}
		}
		return -1
	}
	if idx("b:start") < idx("a:end") {
		t.Errorf("same-project different-MR jobs overlapped: %v", order)
	}
	mu.Unlock()
	q.Close()

	// Pending cap: enqueue beyond cap returns false.
	q2 := NewQueue(1, nil)
	noop := func(ctx context.Context, job Job) error { return nil }
	accepted := 0
	for i := 0; i < maxPendingJobs+10; i++ {
		if q2.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/p", MRIID: i, Run: noop}) {
			accepted++
		}
	}
	if accepted != maxPendingJobs {
		t.Errorf("accepted %d pending jobs, want cap %d", accepted, maxPendingJobs)
	}
	q2.Close()
}

// Finding 12: injective project dir encoding.
func TestProjectDirInjective(t *testing.T) {
	s := &stateStore{root: "/state"}
	seen := map[string]string{}
	for _, p := range []string{"group/a__b", "group/a/b", "group/a_b", "a/b", "a__b", "g/p.q", "g/p_q", "g/%2F"} {
		d := s.projectDir(p)
		if prev, dup := seen[d]; dup {
			t.Errorf("projectDir collision: %q and %q -> %s", prev, p, d)
		}
		seen[d] = p
		if strings.Contains(filepath.Base(d), "/") {
			t.Errorf("projectDir contains separator: %s", d)
		}
	}
}

// Finding 15: clone_url validation, SHA validation, webhook
// secret length warning, token host pinning.
func TestCloneURLAndSHAValidation(t *testing.T) {
	good := []string{
		"https://gitlab.example.com/group/proj.git",
		"http://localhost:8080/group/proj.git",
		"file:///srv/repos/proj.git",
		"/srv/repos/proj.git",
		"../relative/proj.git",
	}
	for _, u := range good {
		if err := validateCloneURL(u); err != nil {
			t.Errorf("validateCloneURL(%q) refused: %v", u, err)
		}
	}
	bad := []string{
		"ext::sh -c evil",
		"-oProxyCommand=evil",
		"https://user:pass@gitlab.example.com/g/p.git",
		"https://gitlab.example.com/g/p.git?x=1",
		"http://gitlab.example.com/g/p.git",
		"ssh://git@gitlab.example.com/g/p.git",
		"git@gitlab.example.com:g/p.git",
		"git://gitlab.example.com/g/p.git",
	}
	for _, u := range bad {
		if err := validateCloneURL(u); err == nil {
			t.Errorf("validateCloneURL(%q) allowed", u)
		}
	}
	if !validSHA("0123456789abcdef0123456789abcdef01234567") {
		t.Error("40-hex SHA refused")
	}
	for _, s := range []string{"", "HEAD", "--upload-pack=touch", "0123", strings.Repeat("g", 40), "refs/heads/main"} {
		if validSHA(s) {
			t.Errorf("validSHA(%q) allowed", s)
		}
	}
	cfg := &Config{}
	cfg.GitLab.WebBase = "https://gitlab.example.com"
	if !cfg.cloneAuthAllowed("https://gitlab.example.com/g/p.git") {
		t.Error("token refused for configured GitLab host")
	}
	if cfg.cloneAuthAllowed("https://evil.example.com/g/p.git") {
		t.Error("token allowed for foreign clone host")
	}
	if cfg.cloneAuthAllowed("/srv/repos/p.git") {
		t.Error("token allowed for local path clone")
	}
}

// Finding 15/7: short webhook secret warns; git token travels via
// env config, never argv.
func TestWebhookSecretWarningAndGitTokenEnv(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "serve.yaml")
	if err := os.WriteFile(cfgPath, []byte("projects:\n  - path: group/proj\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LOCALCI_WEBHOOK_SECRET", "short")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "gltok")
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "shorter than 16") {
			found = true
		}
	}
	if !found {
		t.Errorf("short webhook secret produced no warning: %v", cfg.Warnings)
	}
	// Fake git records argv + env.
	bin := t.TempDir()
	script := "#!/bin/sh\necho \"ARGS:$@\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n" +
		"echo \"ENV:$GIT_CONFIG_COUNT $GIT_CONFIG_KEY_0 $GIT_CONFIG_VALUE_0\" >> \"" + filepath.Join(bin, "calls.txt") + "\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	cfg.gitlabToken = "glpat-secret-token"
	r := &runner{cfg: cfg}
	if err := r.gitAuth(context.Background(), "", true, "clone", "--mirror", "https://gitlab.example.com/g/p.git", "mirror"); err != nil {
		t.Fatal(err)
	}
	if err := r.git(context.Background(), "", "status"); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(filepath.Join(bin, "calls.txt"))
	lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
	if len(lines) != 4 {
		t.Fatalf("fake git calls: %q", calls)
	}
	if strings.Contains(lines[0], "glpat-secret-token") || strings.Contains(lines[0], "extraHeader") {
		t.Errorf("token in git argv: %s", lines[0])
	}
	if !strings.Contains(lines[0], "core.hooksPath=/dev/null") || !strings.Contains(lines[0], "protocol.ext.allow=never") {
		t.Errorf("serve git missing hardening: %s", lines[0])
	}
	if !strings.Contains(lines[1], "http.extraHeader") {
		t.Errorf("token not passed via env config: %s", lines[1])
	}
	if strings.Contains(lines[3], "extraHeader") {
		t.Errorf("unauthenticated git got token env: %s", lines[3])
	}
}
