package serve

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 14 HIGH: webhook project id/path binding + iid validation.
func TestAuditProjectBinding(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v4/projects/99", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"id": 99, "path_with_namespace": "victim/proj"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	r := &runner{gl: newGitLabClient(srv.URL+"/api/v4", "tok"), log: newRedactingLogger(&Config{})}
	// Allowlisted path paired with another project's ID: refuse.
	job := Job{ProjectPath: "group/proj", ProjectID: 99, MRIID: 7}
	if err := r.verifyProjectBinding(context.Background(), job); err == nil {
		t.Fatal("id/path mismatch accepted")
	}
	job.ProjectPath = "victim/proj"
	if err := r.verifyProjectBinding(context.Background(), job); err != nil {
		t.Fatalf("matching binding refused: %v", err)
	}
	for _, bad := range []Job{
		{ProjectPath: "victim/proj", ProjectID: 0, MRIID: 7},
		{ProjectPath: "victim/proj", ProjectID: -1, MRIID: 7},
		{ProjectPath: "victim/proj", ProjectID: 99, MRIID: 0},
		{ProjectPath: "victim/proj", ProjectID: 99, MRIID: -3},
	} {
		if err := r.verifyProjectBinding(context.Background(), bad); err == nil {
			t.Errorf("invalid job accepted: %+v", bad)
		}
	}
	// Payload-level iid/id validation.
	for _, body := range []string{
		`{"object_kind":"merge_request","project":{"id":0,"path_with_namespace":"g/p"},"object_attributes":{"iid":7,"action":"open","state":"opened"}}`,
		`{"object_kind":"merge_request","project":{"id":42,"path_with_namespace":"g/p"},"object_attributes":{"iid":0,"action":"open","state":"opened"}}`,
		`{"object_kind":"note","project":{"id":42,"path_with_namespace":"g/p"},"user":{"username":"a"},"object_attributes":{"id":1,"note":"@localci review","noteable_type":"MergeRequest"},"merge_request":{"iid":0}}`,
		`{"object_kind":"note","project":{"id":-1,"path_with_namespace":"g/p"},"user":{"username":"a"},"object_attributes":{"id":1,"note":"@localci review","noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`,
	} {
		if _, _, err := parseGitLabEvent([]byte(body)); err == nil {
			t.Errorf("invalid payload accepted: %s", body)
		}
	}
}

// 14 HIGH: dedupe recorded only after successful enqueue — a
// failed enqueue (503) must not swallow the platform retry.
func TestAuditWebhookDedupeAfterEnqueue(t *testing.T) {
	t.Setenv("LOCALCI_WEBHOOK_SECRET", "s3cret")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "tok")
	cfg, err := LoadConfig(writeServeConfig(t, "projects:\n  - path: group/proj\nstate_dir: "+t.TempDir()+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"object_kind":"merge_request","project":{"id":42,"path_with_namespace":"group/proj"},"object_attributes":{"iid":7,"action":"open","state":"opened"}}`
	post := func() int {
		req := httptest.NewRequest("POST", "/webhook/gitlab", strings.NewReader(body))
		req.Header.Set("X-Gitlab-Token", "s3cret")
		req.Header.Set("X-Gitlab-Event-UUID", "uuid-1")
		rec := httptest.NewRecorder()
		s.handleGitLabWebhook(rec, req)
		return rec.Code
	}
	// Queue closed: enqueue fails with 503, UUID not recorded.
	s.queue.Close()
	if code := post(); code != http.StatusServiceUnavailable {
		t.Fatalf("closed queue: code %d, want 503", code)
	}
	if s.isSeen("uuid-1") {
		t.Fatal("UUID marked seen despite failed enqueue (retry would be swallowed)")
	}
	// Fresh queue: same UUID now enqueues, then dedupes.
	s.queue = NewQueue(1, nil)
	if code := post(); code != http.StatusOK {
		t.Fatalf("retry: code %d, want 200", code)
	}
	if !s.isSeen("uuid-1") {
		t.Fatal("UUID not marked seen after successful enqueue")
	}
	if code := post(); code != http.StatusOK {
		t.Fatalf("duplicate: code %d", code)
	}
	if pending, _ := s.queue.Stats(); pending != 1 {
		t.Fatalf("duplicate enqueued again: pending=%d", pending)
	}
	fmt.Println("ok")
}
