package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/review"
)

// maxWebhookBody bounds webhook payloads (GitLab MR payloads
// are tens of KB; 2MiB is generous headroom).
const maxWebhookBody = 2 << 20

// Server is the HTTP front end: webhook receiver + health.
type Server struct {
	cfg    *Config
	store  *stateStore
	queue  *Queue
	runner *runner
	log    *slog.Logger
	http   *http.Server

	mu       sync.Mutex
	seenUUID map[string]time.Time // webhook delivery dedupe
}

// NewServer builds the service from config. It creates the
// state store; the GitLab identity is resolved asynchronously
// in Run (best effort, for --check reporting; own-output
// detection is marker-based, so identity failure changes
// nothing about command handling). Identity resolution must
// not block construction or listening: it is an external API
// call, and /healthz has to answer while it is still in flight.
func NewServer(cfg *Config) (*Server, error) {
	store, err := newStateStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	logger := newRedactingLogger(cfg)
	gl := newGitLabClient(cfg.GitLab.APIBase, cfg.gitlabToken)
	r := &runner{cfg: cfg, store: store, gl: gl, log: logger}
	s := &Server{cfg: cfg, store: store, runner: r, log: logger, seenUUID: map[string]time.Time{}}
	s.queue = NewQueue(cfg.Concurrency, func(job Job, err error) {
		logger.Error("job failed", "kind", string(job.Kind), "project", job.ProjectPath, "mr", job.MRIID, "err", err.Error())
	})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("POST /webhook/gitlab", s.handleGitLabWebhook)
	if cfg.GitHub.Enabled {
		mux.HandleFunc("POST /webhook/github", s.handleGitHubWebhook)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		http.NotFound(w, req)
	})
	s.http = &http.Server{
		Addr:              cfg.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return s, nil
}

// Handler exposes the mux (tests).
func (s *Server) Handler() http.Handler { return s.http.Handler }

// Queue exposes the job queue (tests / ops).
func (s *Server) Queue() *Queue { return s.queue }

// Run starts the queue and HTTP server; blocks until ctx ends,
// then shuts down gracefully (in-flight jobs finish).
func (s *Server) Run(ctx context.Context) error {
	s.queue.Start(ctx)
	s.resolveIdentityAsync(ctx)
	errCh := make(chan error, 1)
	go func() {
		s.log.Info("localci serve listening",
			"listen", s.cfg.Listen, "public_url", s.cfg.PublicURL,
			"projects", len(s.cfg.Projects), "provider_mode", s.cfg.Provider.Mode,
			"concurrency", s.cfg.Concurrency)
		errCh <- s.http.ListenAndServe()
	}()
	select {
	case err := <-errCh:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	case <-ctx.Done():
		s.log.Info("shutting down (waiting for in-flight jobs)")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutdownCtx)
		s.queue.Close()
		return nil
	}
}

// resolveIdentityAsync resolves the GitLab identity in the
// background (reporting only). It runs after listen starts so
// a slow or unreachable GitLab API can never delay /healthz.
func (s *Server) resolveIdentityAsync(ctx context.Context) {
	if s.cfg.gitlabToken == "" {
		return
	}
	go func() {
		idCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		if id, err := s.runner.gl.Identity(idCtx); err == nil {
			s.runner.setIdentity(id)
		} else if ctx.Err() == nil {
			s.log.Warn("could not resolve GitLab identity: walkthrough state will be ignored until identity resolves, and a personal token (identity == MR author) cannot carry trusted state — use a dedicated bot/project token", "err", err.Error())
		}
	}()
}

func (s *Server) handleHealth(w http.ResponseWriter, req *http.Request) {
	pending, inflight := s.queue.Stats()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok", "pending": pending, "inflight": inflight,
	})
}

func (s *Server) handleReady(w http.ResponseWriter, req *http.Request) {
	// Ready = state dir writable (store creation proved it) and
	// a token is configured.
	if s.cfg.gitlabToken == "" && !s.cfg.GitHub.Enabled {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "no token configured"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
}

// handleGitLabWebhook authenticates, parses, allowlists, and
// enqueues. It always answers fast: work happens in the queue.
func (s *Server) handleGitLabWebhook(w http.ResponseWriter, req *http.Request) {
	if !verifyGitLabSecret(req.Header.Get("X-Gitlab-Token"), s.cfg.webhookSecret) {
		s.log.Warn("webhook rejected: bad secret", "remote", req.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Dedupe is recorded only AFTER a job is successfully
	// enqueued (below): marking seen up front would swallow the
	// platform's retry when enqueue/parse failed.
	uuid := req.Header.Get("X-Gitlab-Event-UUID")
	if uuid != "" && s.isSeen(uuid) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "duplicate delivery ignored"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxWebhookBody))
	if err != nil {
		http.Error(w, "reading body", http.StatusBadRequest)
		return
	}
	mrEv, noteEv, err := parseGitLabEvent(body)
	if err != nil {
		s.log.Warn("webhook parse failed", "err", err.Error())
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	switch {
	case mrEv != nil:
		if _, ok := s.cfg.Project(mrEv.ProjectPath); !ok {
			s.log.Info("ignoring MR event for non-allowlisted project", "project", mrEv.ProjectPath)
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (not allowlisted)"})
			return
		}
		if !reviewableMRAction(mrEv) {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (not a reviewable action)"})
			return
		}
		job := Job{
			Kind: JobReview, ProjectPath: mrEv.ProjectPath, ProjectID: mrEv.ProjectID,
			MRIID: mrEv.IID, Reason: "mr " + mrEv.Action,
			Run: s.runner.RunReviewJob,
		}
		if !s.queue.Enqueue(job) {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		s.markSeen(uuid)
		writeJSON(w, http.StatusOK, map[string]any{"status": "queued"})
	case noteEv != nil:
		if _, ok := s.cfg.Project(noteEv.ProjectPath); !ok {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (not allowlisted)"})
			return
		}
		if noteEv.System {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (system note)"})
			return
		}
		// Cheap pre-filter: only queue notes that parse as
		// commands (authorisation happens in the runner).
		comment := review.PRComment{ID: fmt.Sprintf("gl:%d", noteEv.NoteID), Author: noteEv.Author, Body: noteEv.Body}
		if len(review.ParseCommands(comment)) == 0 {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (no command)"})
			return
		}
		job := Job{
			Kind: JobCommand, ProjectPath: noteEv.ProjectPath, ProjectID: noteEv.ProjectID,
			MRIID: noteEv.MRIID, Note: noteEv, Reason: "note command",
			Run: s.runner.RunCommandJob,
		}
		if !s.queue.Enqueue(job) {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		s.markSeen(uuid)
		writeJSON(w, http.StatusOK, map[string]any{"status": "queued"})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (unhandled event)"})
	}
}

// isSeen reports whether a delivery UUID was already recorded
// (after a successful enqueue). Entries expire after an hour.
func (s *Server) isSeen(uuid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.seenUUID[uuid]
	return ok && time.Since(t) <= time.Hour
}

// markSeen records a delivery UUID after successful enqueue;
// false = already seen. Empty UUID is a no-op (returns true).
// Entries expire after an hour (GitLab retries within minutes).
func (s *Server) markSeen(uuid string) bool {
	if uuid == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, t := range s.seenUUID {
		if now.Sub(t) > time.Hour {
			delete(s.seenUUID, k)
		}
	}
	if _, ok := s.seenUUID[uuid]; ok {
		return false
	}
	s.seenUUID[uuid] = now
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// newRedactingLogger builds the structured JSON logger. Every
// message and attribute value passes through secret redaction,
// and the configured secrets themselves are scrubbed verbatim
// wherever they appear (defence in depth: review.RedactSecrets
// knows secret shapes; the literal scrub knows our values).
func newRedactingLogger(cfg *Config) *slog.Logger {
	secrets := []string{cfg.webhookSecret, cfg.gitlabToken, cfg.githubSecret, cfg.githubToken}
	base := slog.NewJSONHandler(stderrWriter{}, &slog.HandlerOptions{Level: slog.LevelInfo})
	return slog.New(&redactHandler{next: base, secrets: secrets})
}

type stderrWriter struct{}

func (stderrWriter) Write(p []byte) (int, error) { return os.Stderr.Write(p) }

type redactHandler struct {
	next    slog.Handler
	secrets []string
}

func (h *redactHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactHandler) Handle(ctx context.Context, rec slog.Record) error {
	rec.Message = h.scrub(rec.Message)
	attrs := make([]slog.Attr, 0, rec.NumAttrs())
	rec.Attrs(func(a slog.Attr) bool {
		attrs = append(attrs, slog.String(a.Key, h.scrub(a.Value.String())))
		return true
	})
	nr := slog.NewRecord(rec.Time, rec.Level, rec.Message, rec.PC)
	nr.AddAttrs(attrs...)
	return h.next.Handle(ctx, nr)
}

func (h *redactHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &redactHandler{next: h.next.WithAttrs(attrs), secrets: h.secrets}
}

func (h *redactHandler) WithGroup(name string) slog.Handler {
	return &redactHandler{next: h.next.WithGroup(name), secrets: h.secrets}
}

func (h *redactHandler) scrub(s string) string {
	for _, secret := range h.secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	return review.RedactSecrets(s)
}

// Check validates the service configuration end to end
// (`localci serve --check`): state dir, GitLab identity/token,
// provider reachability (when a model is configured).
func Check(ctx context.Context, cfg *Config) error {
	store, err := newStateStore(cfg.StateDir)
	if err != nil {
		return err
	}
	_ = store
	gl := newGitLabClient(cfg.GitLab.APIBase, cfg.gitlabToken)
	if cfg.gitlabToken != "" {
		id, err := gl.Identity(ctx)
		if err != nil {
			return fmt.Errorf("GitLab token check failed: %w", err)
		}
		fmt.Printf("GitLab token: OK (user %s)\n", id)
	}
	for _, p := range cfg.Projects {
		var proj struct {
			ID int64 `json:"id"`
		}
		if err := gl.get(ctx, "/projects/"+strings.ReplaceAll(p.Path, "/", "%2F"), &proj); err != nil {
			return fmt.Errorf("project %s not reachable with this token: %w", p.Path, err)
		}
		fmt.Printf("Project %s: OK (id %d)\n", p.Path, proj.ID)
	}
	switch cfg.Provider.Mode {
	case ProviderModeNone:
		fmt.Println("Provider: none (deterministic + context review only)")
	case ProviderModeRepo:
		fmt.Println("Provider: per-repo base-ref config (CI-mode behaviour)")
	case ProviderModeService:
		pc := cfg.providerConfig()
		prov := review.NewHTTPProvider(pc)
		// A 1-token chat is the cheapest end-to-end probe.
		if _, err := prov.Docstring(ctx, review.DocstringRequest{
			Symbol: review.Symbol{Name: "Ping"}, Language: "go", Body: "func Ping() {}",
		}); err != nil {
			return fmt.Errorf("provider check failed (%s): %w", pc.Model, err)
		}
		fmt.Printf("Provider: OK (%s at %s)\n", pc.Model, pc.BaseURL)
	}
	fmt.Printf("Webhook secret: set (%d chars)\n", len(cfg.webhookSecret))
	fmt.Printf("State dir: %s\nListen: %s\n", cfg.StateDir, cfg.Listen)
	return nil
}
