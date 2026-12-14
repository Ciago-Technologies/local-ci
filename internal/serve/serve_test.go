package serve

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------- config ----------

func writeServeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "serve.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigValidation(t *testing.T) {
	t.Setenv("LOCALCI_WEBHOOK_SECRET", "s3cret")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "tok")

	cfg, err := LoadConfig(writeServeConfig(t, `
projects:
  - path: group/proj
`))
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.Provider.Mode != ProviderModeNone {
		t.Errorf("mode = %q, want none (no provider block)", cfg.Provider.Mode)
	}
	if cfg.Concurrency != 2 || cfg.Listen != "127.0.0.1:4100" {
		t.Errorf("defaults wrong: %+v", cfg)
	}

	if _, err := LoadConfig(writeServeConfig(t, "projects: []\n")); err == nil {
		t.Error("empty allowlist accepted")
	}
	if _, err := LoadConfig(writeServeConfig(t, "projects:\n  - path: ../evil\n")); err == nil {
		t.Error("path traversal project accepted")
	}
	if _, err := LoadConfig(writeServeConfig(t, `
projects:
  - path: group/proj
provider:
  base_url: http://models.example.com/v1
  model: m
`)); err == nil {
		t.Error("non-loopback http provider accepted")
	}
	t.Setenv("LOCALCI_WEBHOOK_SECRET", "")
	if _, err := LoadConfig(writeServeConfig(t, "projects:\n  - path: group/proj\n")); err == nil {
		t.Error("missing webhook secret accepted")
	}
}

// ---------- webhook auth + parsing ----------

func TestVerifyGitLabSecret(t *testing.T) {
	if !verifyGitLabSecret("abc", "abc") {
		t.Error("matching secret rejected")
	}
	if verifyGitLabSecret("abd", "abc") || verifyGitLabSecret("", "abc") || verifyGitLabSecret("abc", "") {
		t.Error("bad secret accepted")
	}
}

func TestParseGitLabEvents(t *testing.T) {
	mrBody := []byte(`{"object_kind":"merge_request","project":{"id":42,"path_with_namespace":"group/proj"},"object_attributes":{"iid":7,"action":"open","state":"opened","source_branch":"feat","target_branch":"main","last_commit":{"id":"abc"}}}`)
	mr, note, err := parseGitLabEvent(mrBody)
	if err != nil || mr == nil || note != nil {
		t.Fatalf("MR parse: mr=%v note=%v err=%v", mr, note, err)
	}
	if mr.IID != 7 || !reviewableMRAction(mr) {
		t.Errorf("MR event wrong: %+v", mr)
	}
	noteBody := []byte(`{"object_kind":"note","project":{"id":42,"path_with_namespace":"group/proj"},"user":{"username":"anuj"},"object_attributes":{"id":99,"note":"@localci review","system":false,"noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`)
	mr, note, err = parseGitLabEvent(noteBody)
	if err != nil || note == nil || mr != nil {
		t.Fatalf("note parse: mr=%v note=%v err=%v", mr, note, err)
	}
	if note.Author != "anuj" || note.MRIID != 7 {
		t.Errorf("note event wrong: %+v", note)
	}
	mr, note, err = parseGitLabEvent([]byte(`{"object_kind":"push"}`))
	if err != nil || mr != nil || note != nil {
		t.Errorf("push event should be ignored: %v %v %v", mr, note, err)
	}
	if _, _, err = parseGitLabEvent([]byte(`{bad json`)); err == nil {
		t.Error("malformed JSON accepted")
	}
}

// ---------- queue ----------

func TestQueueSerialisesPerMRAndCaps(t *testing.T) {
	var mu sync.Mutex
	var order []string
	maxConcurrent := 0
	current := 0
	run := func(name string, d time.Duration) func(ctx context.Context, job Job) error {
		return func(ctx context.Context, job Job) error {
			mu.Lock()
			current++
			if current > maxConcurrent {
				maxConcurrent = current
			}
			order = append(order, name+":start")
			mu.Unlock()
			time.Sleep(d)
			mu.Lock()
			order = append(order, name+":end")
			current--
			mu.Unlock()
			return nil
		}
	}
	q := NewQueue(2, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx)
	// Same MR: serial (command jobs are never superseded).
	// Different MRs: parallel up to cap 2.
	q.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/p", MRIID: 1, Run: run("a", 60*time.Millisecond)})
	q.Enqueue(Job{Kind: JobCommand, ProjectPath: "g/p", MRIID: 1, Run: run("b", 10*time.Millisecond)})
	q.Enqueue(Job{Kind: JobReview, ProjectPath: "g/p", MRIID: 2, Run: run("c", 60*time.Millisecond)})
	q.Enqueue(Job{Kind: JobReview, ProjectPath: "g/p", MRIID: 3, Run: run("d", 10*time.Millisecond)})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(order) == 8
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != 8 {
		t.Fatalf("jobs did not all run: %v", order)
	}
	if maxConcurrent > 2 {
		t.Errorf("concurrency cap violated: %d", maxConcurrent)
	}
	// b must start after a ends (same MR serialisation). Note b
	// supersedes a only if a is still queued; a started first
	// here, so both run, serially.
	idx := func(s string) int {
		for i, o := range order {
			if o == s {
				return i
			}
		}
		return -1
	}
	if idx("b:start") < idx("a:end") {
		t.Errorf("same-MR jobs overlapped: %v", order)
	}
	q.Close()
}

func TestQueueSupersedesQueuedReview(t *testing.T) {
	var mu sync.Mutex
	var ran []string
	block := make(chan struct{})
	q := NewQueue(1, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.Start(ctx)
	q.Enqueue(Job{Kind: JobReview, ProjectPath: "g/p", MRIID: 9, Run: func(ctx context.Context, job Job) error {
		<-block
		mu.Lock()
		ran = append(ran, "blocker")
		mu.Unlock()
		return nil
	}})
	// Two queued reviews for MR 1: the second supersedes the first.
	q.Enqueue(Job{Kind: JobReview, ProjectPath: "g/p", MRIID: 1, Run: func(ctx context.Context, job Job) error {
		mu.Lock()
		ran = append(ran, "stale")
		mu.Unlock()
		return nil
	}})
	q.Enqueue(Job{Kind: JobReview, ProjectPath: "g/p", MRIID: 1, Run: func(ctx context.Context, job Job) error {
		mu.Lock()
		ran = append(ran, "fresh")
		mu.Unlock()
		return nil
	}})
	close(block)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		done := len(ran) == 2
		mu.Unlock()
		if done {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 2 || ran[1] != "fresh" {
		t.Errorf("supersede failed: %v", ran)
	}
	q.Close()
}

// ---------- GitHub adapter ----------

func TestGitHubSignatureAndParse(t *testing.T) {
	body := []byte(`{"action":"opened"}`)
	// Compute a valid signature the way GitHub does.
	mac := hmacSHA256("hooksecret", body)
	if !verifyGitHubSignature(body, "sha256="+mac, "hooksecret") {
		t.Error("valid signature rejected")
	}
	if verifyGitHubSignature(body, "sha256="+mac, "wrong") {
		t.Error("wrong-secret signature accepted")
	}
	prBody := []byte(`{"action":"synchronize","pull_request":{"number":3,"state":"open","head":{"sha":"abc","ref":"feat"},"base":{"sha":"def","ref":"main"}},"repository":{"full_name":"o/r"}}`)
	mr, _, err := parseGitHubEvent("pull_request", prBody)
	if err != nil || mr == nil || mr.IID != 3 || mr.State != "opened" {
		t.Errorf("PR parse wrong: %+v %v", mr, err)
	}
	if !reviewableGitHubAction("synchronize") || reviewableGitHubAction("closed") {
		t.Error("action filter wrong")
	}
}

func hmacSHA256(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return fmt.Sprintf("%x", mac.Sum(nil))
}

// ---------- fake GitLab end-to-end ----------

type fakeGitLab struct {
	mu          sync.Mutex
	notes       []map[string]any
	discussions []map[string]any
	nextNoteID  int64
	nextDiscID  int
	mrJSON      map[string]any
	issueJSON   map[string]any
}

func (f *fakeGitLab) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v4/user", func(w http.ResponseWriter, r *http.Request) {
		// The service identity equals the MR author (personal-token
		// deployment): commands from that author must still work.
		writeJSON(w, 200, map[string]any{"username": "anuj"})
	})
	mux.HandleFunc("GET /api/v4/projects/42", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"id": 42, "path_with_namespace": "group/proj"})
	})
	mux.HandleFunc("GET /api/v4/projects/42/merge_requests/7", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, f.mrJSON)
	})
	mux.HandleFunc("GET /api/v4/projects/42/issues/5", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, f.issueJSON)
	})
	mux.HandleFunc("GET /api/v4/projects/42/merge_requests/7/notes", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, 200, f.notes)
	})
	mux.HandleFunc("POST /api/v4/projects/42/merge_requests/7/notes", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.nextNoteID++
		note := map[string]any{
			"id": f.nextNoteID, "body": body["body"], "system": false,
			"author": map[string]any{"username": "localci-bot"},
		}
		f.notes = append(f.notes, note)
		f.mu.Unlock()
		writeJSON(w, 201, note)
	})
	mux.HandleFunc("PUT /api/v4/projects/42/merge_requests/7/notes/{id}", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		for _, n := range f.notes {
			if fmt.Sprintf("%v", n["id"]) == r.PathValue("id") || fmt.Sprintf("%.0f", n["id"]) == r.PathValue("id") {
				n["body"] = body["body"]
			}
		}
		f.mu.Unlock()
		writeJSON(w, 200, map[string]any{"id": r.PathValue("id")})
	})
	mux.HandleFunc("GET /api/v4/projects/42/merge_requests/7/discussions", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSON(w, 200, f.discussions)
	})
	mux.HandleFunc("POST /api/v4/projects/42/merge_requests/7/discussions", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.nextDiscID++
		f.nextNoteID++
		disc := map[string]any{
			"id": fmt.Sprintf("disc-%d", f.nextDiscID),
			"notes": []map[string]any{{
				"id": f.nextNoteID, "body": body["body"], "system": false,
				"author":   map[string]any{"username": "localci-bot"},
				"position": body["position"],
			}},
		}
		f.discussions = append(f.discussions, disc)
		f.mu.Unlock()
		writeJSON(w, 201, disc)
	})
	mux.HandleFunc("POST /api/v4/projects/42/merge_requests/7/discussions/{id}/notes", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.nextNoteID++
		note := map[string]any{
			"id": f.nextNoteID, "body": body["body"], "system": false,
			"author": map[string]any{"username": "localci-bot"},
		}
		f.notes = append(f.notes, note)
		f.mu.Unlock()
		writeJSON(w, 201, note)
	})
	mux.HandleFunc("PUT /api/v4/projects/42/merge_requests/7/discussions/{id}", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"id": r.PathValue("id")})
	})
	mux.HandleFunc("POST /api/v4/projects/42/merge_requests/7/approve", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 201, map[string]any{})
	})
	return mux
}

func (f *fakeGitLab) addAuthorNote(id int64, body, author string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.notes = append(f.notes, map[string]any{
		"id": id, "body": body, "system": false,
		"author": map[string]any{"username": author},
	})
	if id > f.nextNoteID {
		f.nextNoteID = id
	}
}

func (f *fakeGitLab) allBodies() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, n := range f.notes {
		out = append(out, fmt.Sprintf("%v", n["body"]))
	}
	for _, d := range f.discussions {
		if notes, ok := d["notes"].([]map[string]any); ok {
			for _, n := range notes {
				out = append(out, fmt.Sprintf("%v", n["body"]))
			}
		}
	}
	return out
}

func (f *fakeGitLab) waitForBody(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, b := range f.allBodies() {
			if strings.Contains(b, substr) {
				return b
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for body containing %q; bodies: %v", substr, f.allBodies())
	return ""
}

func gitCmd(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=t@t.dev",
		"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=t@t.dev")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// fixtureRepo builds a repo whose MR head adds an ignored-error
// bug and an undocumented exported function.
func fixtureRepo(t *testing.T) (path, baseSHA, headSHA string) {
	t.Helper()
	dir := t.TempDir()
	gitCmd(t, dir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/fixture\n\ngo 1.23\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-qm", "base")
	baseSHA = gitCmd(t, dir, "rev-parse", "HEAD")
	gitCmd(t, dir, "checkout", "-qb", "feat")
	buggy := `package main

import "os"

func GreetUser(name string) string {
	return "hi " + name
}

func load() {
	cfg, _ := os.ReadFile("config.txt")
	_ = cfg
}
`
	if err := os.WriteFile(filepath.Join(dir, "api.go"), []byte(buggy), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, dir, "add", "-A")
	gitCmd(t, dir, "commit", "-qm", "add greeting, fixes #5")
	headSHA = gitCmd(t, dir, "rev-parse", "HEAD")
	return dir, baseSHA, headSHA
}

func TestServeEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo, baseSHA, headSHA := fixtureRepo(t)
	fake := &fakeGitLab{
		mrJSON: map[string]any{
			"iid": 7, "title": "Add greeting", "description": "Implements the greeting. Closes #5",
			"state": "opened", "source_branch": "feat", "target_branch": "main",
			"author":    map[string]any{"username": "anuj"},
			"diff_refs": map[string]any{"base_sha": baseSHA, "head_sha": headSHA, "start_sha": baseSHA},
		},
		issueJSON: map[string]any{
			"iid": 5, "title": "Users need a greeting", "description": "Add a greeting function.",
			"labels": []string{"feature"}, "state": "opened", "web_url": "https://example.invalid/issues/5",
		},
	}
	glSrv := httptest.NewServer(fake.handler())
	defer glSrv.Close()

	t.Setenv("LOCALCI_WEBHOOK_SECRET", "whsec")
	t.Setenv("LOCALCI_GITLAB_TOKEN", "gltok")
	stateDir := t.TempDir()
	cfgPath := writeServeConfig(t, fmt.Sprintf(`
listen: 127.0.0.1:0
state_dir: %s
gitlab:
  api_base: %s/api/v4
  web_base: %s
projects:
  - path: group/proj
    clone_url: %s
`, stateDir, glSrv.URL, glSrv.URL, repo))
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv.queue.Start(ctx)
	defer srv.queue.Close()
	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()

	post := func(body string, secret string) *http.Response {
		req, _ := http.NewRequest(http.MethodPost, httpSrv.URL+"/webhook/gitlab", strings.NewReader(body))
		req.Header.Set("X-Gitlab-Token", secret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// Bad secret is rejected.
	mrEvent := fmt.Sprintf(`{"object_kind":"merge_request","project":{"id":42,"path_with_namespace":"group/proj"},"object_attributes":{"iid":7,"action":"open","state":"opened","source_branch":"feat","target_branch":"main","last_commit":{"id":%q}}}`, headSHA)
	resp := post(mrEvent, "wrong")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad secret: got %d, want 401", resp.StatusCode)
	}

	// MR open triggers an automatic review with no CI config.
	resp = post(mrEvent, "whsec")
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("webhook: got %d", resp.StatusCode)
	}
	fake.waitForBody(t, "ignored (blank identifier)", 60*time.Second)
	fake.waitForBody(t, "<!-- localci-review -->", 10*time.Second)

	// Find the finding ID from persisted state, then explain it.
	st, err := srv.store.LoadMRState("group/proj", 7)
	if err != nil || len(st.LastFindings) == 0 {
		t.Fatalf("no persisted findings: %v %+v", err, st)
	}
	var fid string
	for _, f := range st.LastFindings {
		if f.Source == "rule:error-handling/ignored-error" {
			fid = f.ID
		}
	}
	if fid == "" {
		t.Fatalf("ignored-error finding not persisted: %+v", st.LastFindings)
	}
	noteEvent := fmt.Sprintf(`{"object_kind":"note","project":{"id":42,"path_with_namespace":"group/proj"},"user":{"username":"anuj"},"object_attributes":{"id":1001,"note":"@localci explain %s","system":false,"noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`, fid)
	fake.addAuthorNote(1001, "@localci explain "+fid, "anuj")
	resp = post(noteEvent, "whsec")
	resp.Body.Close()
	fake.waitForBody(t, "localci-reply: gl:1001", 30*time.Second)

	// Docstring command posts a suggestion for GreetUser.
	docEvent := `{"object_kind":"note","project":{"id":42,"path_with_namespace":"group/proj"},"user":{"username":"anuj"},"object_attributes":{"id":1002,"note":"@localci docstring","system":false,"noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`
	fake.addAuthorNote(1002, "@localci docstring", "anuj")
	resp = post(docEvent, "whsec")
	resp.Body.Close()
	fake.waitForBody(t, "// GreetUser greet user.", 30*time.Second)

	// A non-author command is ignored.
	badEvent := `{"object_kind":"note","project":{"id":42,"path_with_namespace":"group/proj"},"user":{"username":"mallory"},"object_attributes":{"id":1003,"note":"@localci dismiss ` + fid + `","system":false,"noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`
	before := len(fake.allBodies())
	resp = post(badEvent, "whsec")
	resp.Body.Close()
	time.Sleep(500 * time.Millisecond)
	if len(fake.allBodies()) != before {
		t.Errorf("non-author command produced output: %v", fake.allBodies()[before:])
	}

	// The service's own reply (marker-carrying) never retriggers,
	// even though its author is the service identity.
	ownEvent := `{"object_kind":"note","project":{"id":42,"path_with_namespace":"group/proj"},"user":{"username":"anuj"},"object_attributes":{"id":1004,"note":"Explanation text\n\n<!-- localci-reply: gl:1001 -->","system":false,"noteable_type":"MergeRequest"},"merge_request":{"iid":7}}`
	before = len(fake.allBodies())
	resp = post(ownEvent, "whsec")
	resp.Body.Close()
	time.Sleep(500 * time.Millisecond)
	if len(fake.allBodies()) != before {
		t.Errorf("own marked reply produced output: %v", fake.allBodies()[before:])
	}
}
