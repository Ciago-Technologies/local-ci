package serve

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Kit Test 9 (5 Dec 2026): /healthz refused connections because
// NewServer resolved the GitLab identity synchronously (15 s
// timeout) before listening, and the gitlab.com call outlasted
// the startup window. Identity is reporting-only: health must
// answer while the identity call is still in flight.
func TestHealthzAnswersWhileIdentityResolves(t *testing.T) {
	release := make(chan struct{})
	identityHit := make(chan struct{}, 1)
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v4/user" {
			select {
			case identityHit <- struct{}{}:
			default:
			}
			<-release // hang until the test lets go
			fmt.Fprint(w, `{"username":"slowuser"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer gl.Close()
	defer close(release)

	// Pick a free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	t.Setenv("LOCALCI_WEBHOOK_SECRET", "test-secret")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "dummy")
	cfg, err := LoadConfig(writeServeConfig(t, fmt.Sprintf(`
listen: %s
state_dir: %s
gitlab:
  api_base: %s/api/v4
projects:
  - path: example/project
provider:
  mode: none
`, addr, t.TempDir(), gl.URL)))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runErr := make(chan error, 1)
	go func() { runErr <- srv.Run(ctx) }()

	// The identity call must be in flight (proving the hang is
	// real), yet /healthz must answer promptly.
	select {
	case <-identityHit:
	case <-time.After(5 * time.Second):
		t.Fatal("identity resolution never started")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := http.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("/healthz did not answer within 2s while identity resolution hung (err=%v)", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if id := srv.runner.Identity(); id != "" {
		t.Errorf("identity = %q before release, want empty", id)
	}
	// Let the identity call finish; it must land eventually.
	release <- struct{}{}
	deadline = time.Now().Add(5 * time.Second)
	for srv.runner.Identity() != "slowuser" {
		if time.Now().After(deadline) {
			t.Fatal("identity never resolved after release")
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop after cancel")
	}
}
