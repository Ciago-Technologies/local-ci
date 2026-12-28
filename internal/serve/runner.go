package serve

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/gitx"
	"github.com/Ciago-Technologies/local-ci/internal/review"
)

// runner executes review and command jobs for one project. Jobs
// for the same MR are serialised by the queue, so the runner may
// reuse one working copy per project safely.
type runner struct {
	cfg   *Config
	store *stateStore
	gl    *gitlabClient
	log   *slog.Logger
	// identity is the service's GitLab username, resolved for
	// --check reporting. It is deliberately NOT used to filter
	// command notes: with a personal token it equals the MR
	// author, so own-output detection is marker-based instead.
	// Resolved asynchronously after listen (see resolveIdentity):
	// health must never wait on an external API call. Kit Test 9
	// (5 Dec 2026) failed connection-refused because the
	// synchronous identity call outlasted the startup window.
	identityMu sync.RWMutex
	identity   string
}

func (r *runner) setIdentity(id string) {
	r.identityMu.Lock()
	r.identity = id
	r.identityMu.Unlock()
}

func (r *runner) Identity() string {
	r.identityMu.RLock()
	defer r.identityMu.RUnlock()
	return r.identity
}

func (r *runner) target(projectID int64, iid int) review.PRTarget {
	return review.PRTarget{
		Platform: "gitlab",
		Project:  fmt.Sprintf("%d", projectID),
		IID:      iid,
		APIBase:  r.cfg.GitLab.APIBase,
		Token:    r.cfg.gitlabToken,
		WebBase:  "", // filled per project below
	}
}

func (r *runner) poster(projectID int64, iid int, projectPath, workDir string) *review.PRPoster {
	t := r.target(projectID, iid)
	t.WebBase = r.cfg.GitLab.WebBase + "/" + projectPath
	return &review.PRPoster{Target: t, Dir: workDir}
}

// posterForMR builds a poster carrying the MR's diff refs
// (GitLab discussion positions need real base/start SHAs).
func (r *runner) posterForMR(job Job, mr *MRInfo, workDir string) *review.PRPoster {
	p := r.poster(job.ProjectID, job.MRIID, job.ProjectPath, workDir)
	p.DiffBaseSHA = mr.BaseSHA
	p.DiffStartSHA = mr.StartSHA
	p.Author = mr.Author
	return p
}

// verifyProjectBinding binds the webhook's numeric project ID
// to the allowlisted project path via the API: allowlisting and
// cloning key on the path, API calls key on the ID, so a payload
// pairing an allowlisted path with another project's ID must
// never run (it would post/clone across projects).
func (r *runner) verifyProjectBinding(ctx context.Context, job Job) error {
	if job.ProjectID <= 0 {
		return fmt.Errorf("webhook project id %d is invalid", job.ProjectID)
	}
	if job.MRIID <= 0 {
		return fmt.Errorf("webhook MR iid %d is invalid", job.MRIID)
	}
	path, err := r.gl.ProjectPath(ctx, job.ProjectID)
	if err != nil {
		return fmt.Errorf("verifying project binding: %w", err)
	}
	if path != job.ProjectPath {
		return fmt.Errorf("webhook project id %d belongs to %q, not allowlisted %q — refusing", job.ProjectID, path, job.ProjectPath)
	}
	return nil
}

// validSHA reports whether s is a full commit id (SHA-1 or
// SHA-256 repos). MR diff refs come from the platform API and
// are used as git operands (checkout, diff ranges): anything
// else (option-shaped, ref-shaped) is refused before git runs.
func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			return false
		}
	}
	return true
}

// RunReviewJob executes one MR review job end to end.
func (r *runner) RunReviewJob(ctx context.Context, job Job) error {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.reviewTimeout)
	defer cancel()
	proj, ok := r.cfg.Project(job.ProjectPath)
	if !ok {
		return fmt.Errorf("project %q is not allowlisted", job.ProjectPath)
	}
	if err := r.verifyProjectBinding(ctx, job); err != nil {
		return err
	}
	mr, err := r.gl.FetchMR(ctx, job.ProjectID, job.MRIID)
	if err != nil {
		return fmt.Errorf("fetching MR: %w", err)
	}
	if mr.State != "opened" {
		r.log.Info("skipping review: MR not open", "project", job.ProjectPath, "mr", job.MRIID, "state", mr.State)
		return nil
	}
	if mr.BaseSHA == "" || mr.HeadSHA == "" {
		return fmt.Errorf("MR %d has no diff refs yet", job.MRIID)
	}
	if !validSHA(mr.BaseSHA) || !validSHA(mr.HeadSHA) || (mr.StartSHA != "" && !validSHA(mr.StartSHA)) {
		return fmt.Errorf("MR %d has invalid diff ref SHAs", job.MRIID)
	}
	work, err := r.prepareWorktree(ctx, proj, mr.HeadSHA)
	if err != nil {
		r.notifyFailure(ctx, job, mr.HeadSHA, err)
		return err
	}
	err = r.reviewMR(ctx, job, proj, mr, work, false)
	if err != nil {
		r.notifyFailure(ctx, job, mr.HeadSHA, err)
	}
	return err
}

// reviewMR runs the pipeline and posts results. fullReview
// re-posts everything (marker dedupe still applies).
func (r *runner) reviewMR(ctx context.Context, job Job, proj ProjectConfig, mr *MRInfo, work string, fullReview bool) error {
	poster := r.posterForMR(job, mr, work)

	// Trust: config + learnings from the base ref only.
	cfg, cfgNotes, err := review.LoadConfigPR(work, mr.BaseSHA)
	if err != nil {
		return fmt.Errorf("loading base config: %w", err)
	}
	r.applyProviderMode(&cfg)

	// Prior state: walkthrough marker (author-verified by
	// FetchState) merged with service-persisted state.
	prevState, walkthroughID, err := poster.FetchState(ctx)
	if err != nil {
		return fmt.Errorf("fetching review state: %w", err)
	}
	saved, err := r.store.LoadMRState(job.ProjectPath, job.MRIID)
	if err != nil {
		r.log.Warn("service MR state unreadable; continuing from walkthrough state", "err", err.Error())
		saved = MRState{}
	}
	prevState = mergePRState(prevState, saved.PRState)
	if walkthroughID == "" {
		walkthroughID = saved.WalkthroughID
	}

	// Pending @localci commands (covers missed note webhooks).
	var commands []review.Command
	if comments, cerr := poster.FetchComments(ctx); cerr == nil {
		commands = review.NewCommands(comments, mr.Author, prevState.ProcessedCommands)
	} else {
		r.log.Warn("could not fetch MR comments", "err", cerr.Error())
	}
	for _, cmd := range commands {
		switch cmd.Kind {
		case review.CmdReview:
			fullReview = true
		case review.CmdDismiss:
			if f, rerr := resolveDismissTarget(prevState, cmd.FindingID); rerr == nil {
				if !contains(prevState.Dismissed, f.ID) {
					prevState.Dismissed = append(prevState.Dismissed, f.ID)
				}
			}
		}
	}
	if fullReview {
		prevState.Posted = nil
		prevState.PostedDetails = nil
	}

	// Full-diff review; the incremental slice only prioritises
	// new inline comments (v0.11.1 rule).
	diffOpts := review.DiffOptions{Dir: work, Base: mr.BaseSHA}
	if prevState.HeadSHA != "" && prevState.HeadSHA != mr.HeadSHA && !fullReview {
		if incDiff, ierr := review.GitDiff(review.DiffOptions{Dir: work, FromSHA: prevState.HeadSHA}); ierr == nil {
			incCS := review.BuildChangeSet(work, incDiff, cfg)
			poster.IncrementalLines = map[string]map[int]bool{}
			for _, fd := range incCS.Files {
				poster.IncrementalLines[fd.Path] = fd.AddedSet()
			}
		}
	}
	diff, err := review.GitDiff(diffOpts)
	if err != nil {
		return fmt.Errorf("computing MR diff: %w", err)
	}
	cs := review.BuildChangeSet(work, diff, cfg)

	pipe := &review.Pipeline{
		Cfg: cfg, Dir: work, PRMode: true, BaseRef: mr.BaseSHA,
		PRMeta:         review.PRMeta{Title: mr.Title, Body: mr.Description, Author: mr.Author},
		ExtraLearnings: r.store.LoadServiceLearnings(job.ProjectPath),
	}
	pipe.Notes = append(pipe.Notes, cfgNotes...)
	for _, w := range cfg.Warnings {
		pipe.Notes = append(pipe.Notes, "Config warning: "+w)
	}
	pipe.Summary = "MR title: " + mr.Title + "\n\n" + mr.Description
	if issues := r.linkedIssues(ctx, poster, work, mr); len(issues) > 0 {
		pipe.Summary += "\n\n" + review.LinkedIssuesContext(issues)
	}
	if len(prevState.Dismissed) > 0 {
		pipe.DismissedIDs = map[string]bool{}
		for _, id := range prevState.Dismissed {
			pipe.DismissedIDs[id] = true
		}
	}
	if cfg.Context.Enabled {
		embedder := review.NewHTTPEmbedder(cfg.Provider)
		var emb review.Embedder
		if embedder != nil {
			emb = embedder
		}
		ix, _, ierr := review.BuildOrRefreshIndexUntrusted(ctx, work, cfg, emb)
		if ierr != nil && ix == nil {
			r.log.Warn("repo index unavailable; continuing without context", "err", ierr.Error())
		} else {
			pipe.Index = ix
			pipe.Embedder = emb
			pipe.BaseContents = loadBaseContents(work, mr.BaseSHA, cs)
		}
	}
	if !cfg.NoModel {
		pipe.Provider = review.NewHTTPProvider(cfg.Provider).WithTier(cfg.Tier)
		if cfg.Frontier != nil {
			pipe.Frontier = review.NewHTTPProvider(*cfg.Frontier).WithTier(review.ModelTierFrontier)
			pipe.Verifier = pipe.Frontier
		}
	}

	res, err := pipe.Run(ctx, cs)
	if err != nil {
		return fmt.Errorf("review pipeline: %w", err)
	}
	if cfg.VerifyFixes || r.cfg.VerifyFixes {
		review.VerifyFixes(ctx, work, pipe.Index, &res, review.FixVerifyOptions{})
	}

	// Process commands against this run's findings.
	for _, cmd := range commands {
		review.AddProcessedCommand(&prevState, cmd.Comment.ID)
		r.handleCommand(ctx, job, proj, mr, work, poster, pipe, &res, &prevState, cmd, cs)
	}

	newState, err := poster.Post(ctx, res, prevState, walkthroughID)
	if err != nil {
		return fmt.Errorf("posting review: %w", err)
	}
	for _, w := range poster.Warnings {
		r.log.Warn("posting warning", "warning", w)
	}
	saved.PRState = newState
	saved.LastFindings = res.Findings
	saved.HeadSHA = mr.HeadSHA
	saved.BaseSHA = mr.BaseSHA
	saved.LastFailureSHA = ""
	if err := r.store.SaveMRState(job.ProjectPath, job.MRIID, saved); err != nil {
		r.log.Warn("persisting MR state failed", "err", err.Error())
	}
	r.log.Info("review posted",
		"project", job.ProjectPath, "mr", job.MRIID,
		"findings", len(res.Findings), "state", res.ReviewState)
	return nil
}

// RunCommandJob handles one note-event command instantly,
// acting on stored findings where possible.
func (r *runner) RunCommandJob(ctx context.Context, job Job) error {
	ctx, cancel := context.WithTimeout(ctx, r.cfg.reviewTimeout)
	defer cancel()
	proj, ok := r.cfg.Project(job.ProjectPath)
	if !ok {
		return fmt.Errorf("project %q is not allowlisted", job.ProjectPath)
	}
	if job.Note == nil {
		return fmt.Errorf("command job without note")
	}
	if err := r.verifyProjectBinding(ctx, job); err != nil {
		return err
	}
	note := job.Note
	// Never react to system notes or to our own output. Our
	// output is identified by its markers, NOT by author: with a
	// personal token the service identity IS the MR author, and
	// an author-based guard would silently drop every legitimate
	// command. ParseCommands applies the same marker rule, and
	// ProcessedCommands dedupe prevents loops.
	if note.System || strings.Contains(note.Body, review.WalkthroughMarker) || strings.Contains(note.Body, "<!-- localci-") {
		return nil
	}
	mr, err := r.gl.FetchMR(ctx, job.ProjectID, job.MRIID)
	if err != nil {
		return fmt.Errorf("fetching MR: %w", err)
	}
	if mr.State != "opened" {
		return nil
	}
	// Only the MR author may drive LocalCI (fail closed).
	if mr.Author == "" || !strings.EqualFold(note.Author, mr.Author) {
		r.log.Info("ignoring @localci command from non-author", "project", job.ProjectPath, "mr", job.MRIID, "author", note.Author)
		return nil
	}
	comment := review.PRComment{
		ID:           fmt.Sprintf("gl:%d", note.NoteID),
		Author:       note.Author,
		Body:         note.Body,
		DiscussionID: note.DiscussionID,
	}
	saved, _ := r.store.LoadMRState(job.ProjectPath, job.MRIID)
	commands := review.NewCommands([]review.PRComment{comment}, mr.Author, saved.PRState.ProcessedCommands)
	if len(commands) == 0 {
		return nil
	}
	work, err := r.prepareWorktree(ctx, proj, mr.HeadSHA)
	if err != nil {
		return err
	}
	poster := r.posterForMR(job, mr, work)
	prevState := saved.PRState

	// A review command (or no stored findings yet) runs the full
	// review cycle, which also processes these commands. Stored
	// findings from a DIFFERENT head are stale: explain/fix/
	// dismiss against them could post suggestions for lines that
	// moved or vanished, so a head change also forces the full
	// cycle (which revalidates evidence at the current head).
	needsReview := len(saved.LastFindings) == 0 ||
		(saved.HeadSHA != "" && saved.HeadSHA != mr.HeadSHA)
	for _, cmd := range commands {
		if cmd.Kind == review.CmdReview || cmd.Kind == review.CmdDocstring {
			needsReview = true
		}
	}
	if needsReview {
		return r.reviewMR(ctx, job, proj, mr, work, hasKind(commands, review.CmdReview))
	}

	res := review.Result{Findings: saved.LastFindings, HeadSHA: mr.HeadSHA}
	// Rebuild the changeset + index for explain/docstring paths.
	cfg, _, err := review.LoadConfigPR(work, mr.BaseSHA)
	if err != nil {
		return err
	}
	r.applyProviderMode(&cfg)
	diff, err := review.GitDiff(review.DiffOptions{Dir: work, Base: mr.BaseSHA})
	if err != nil {
		return err
	}
	cs := review.BuildChangeSet(work, diff, cfg)
	pipe := &review.Pipeline{Cfg: cfg, Dir: work, PRMode: true, BaseRef: mr.BaseSHA}
	if cfg.Context.Enabled {
		if ix, _, ierr := review.BuildOrRefreshIndexUntrusted(ctx, work, cfg, nil); ierr == nil || ix != nil {
			pipe.Index = ix
		}
	}
	for _, cmd := range commands {
		review.AddProcessedCommand(&prevState, cmd.Comment.ID)
		r.handleCommand(ctx, job, proj, mr, work, poster, pipe, &res, &prevState, cmd, cs)
	}
	saved.PRState = prevState
	saved.LastFindings = res.Findings
	return r.store.SaveMRState(job.ProjectPath, job.MRIID, saved)
}

// handleCommand executes one @localci command, mutating res /
// prevState for dismissals (mirrors CI-mode semantics).
func (r *runner) handleCommand(ctx context.Context, job Job, proj ProjectConfig, mr *MRInfo, work string, poster *review.PRPoster, pipe *review.Pipeline, res *review.Result, prevState *review.PRState, cmd review.Command, cs review.ChangeSet) {
	switch cmd.Kind {
	case review.CmdReview:
		_ = poster.PostReply(ctx, cmd, "Full re-review requested — running it now; results are in the walkthrough comment.")
	case review.CmdExplain:
		if f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID); rerr == nil {
			content := ""
			if pipe.Index != nil {
				content, _ = pipe.Index.Content(f.File)
			}
			_ = poster.PostReply(ctx, cmd, review.ExplainFinding(f, content))
		} else {
			_ = poster.PostReply(ctx, cmd, "Finding `"+cmd.FindingID+"` could not be resolved: "+rerr.Error())
		}
	case review.CmdFix:
		f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID)
		if rerr == nil && pipe.Index != nil {
			// Revalidate the suggestion (incl. its exact range)
			// against current head content: stored findings must
			// not carry a stale/forged SuggestionReady or EndLine.
			if content, ok := pipe.Index.Content(f.File); ok {
				f.SuggestionReady = review.SuggestionEvidenceOK(f, content)
			} else {
				f.SuggestionReady = false
			}
		}
		if rerr != nil {
			_ = poster.PostReply(ctx, cmd, "Finding `"+cmd.FindingID+"` could not be resolved: "+rerr.Error())
		} else if review.OneClickAllowed(f) {
			if err := poster.PostSuggestionComment(ctx, f, mr.HeadSHA); err != nil {
				r.log.Warn("@localci fix posting failed", "err", err.Error())
				_ = poster.PostReply(ctx, cmd, "Could not post the suggestion: "+err.Error())
			}
		} else {
			_ = poster.PostReply(ctx, cmd, "No verified one-click fix is available for finding `"+cmd.FindingID+"`."+fixNoteSuffix(f))
		}
	case review.CmdDismiss:
		f, rerr := review.ResolveFindingID(res.Findings, cmd.FindingID)
		if rerr != nil {
			f, rerr = resolveDismissTarget(*prevState, cmd.FindingID)
		}
		if rerr != nil {
			_ = poster.PostReply(ctx, cmd, "Dismissal not applied: "+rerr.Error())
			return
		}
		if !contains(prevState.Dismissed, f.ID) {
			prevState.Dismissed = append(prevState.Dismissed, f.ID)
			kept := res.Findings[:0]
			for _, rf := range res.Findings {
				if rf.ID != f.ID {
					kept = append(kept, rf)
				}
			}
			res.Findings = kept
			res.Suppressed++
			review.RefreshSummary(res)
			res.ReviewState = review.DecideReviewState(*res, pipe.Cfg)
		}
		if err := r.store.AppendServiceLearning(job.ProjectPath, f, cmd.Note); err != nil {
			r.log.Warn("recording service learning failed", "err", err.Error())
		}
		resolved, rerr2 := poster.ResolveThread(ctx, cmd)
		msg := "Dismissed finding `" + f.ID + "`. The service will not flag it again on this project."
		if resolved {
			msg += " Thread resolved."
		} else if rerr2 != nil {
			msg += " (Thread could not be auto-resolved: " + rerr2.Error() + ")"
		}
		_ = poster.PostReply(ctx, cmd, msg)
	case review.CmdDocstring:
		r.handleDocstring(ctx, job, mr, poster, pipe, cmd, cs)
	}
}

// handleDocstring generates and posts docstring suggestions.
func (r *runner) handleDocstring(ctx context.Context, job Job, mr *MRInfo, poster *review.PRPoster, pipe *review.Pipeline, cmd review.Command, cs review.ChangeSet) {
	if !r.cfg.DocstringsEnabled() {
		_ = poster.PostReply(ctx, cmd, "Docstring generation is disabled in the service configuration.")
		return
	}
	if pipe.Index == nil {
		_ = poster.PostReply(ctx, cmd, "Docstring generation needs the repo index, which is unavailable for this review.")
		return
	}
	var doc review.Docstringer
	if !pipe.Cfg.NoModel {
		doc = review.NewHTTPProvider(pipe.Cfg.Provider).WithTier(pipe.Cfg.Tier)
	}
	findings := review.DocstringFindings(ctx, cs, pipe.Index, doc)
	if len(findings) == 0 {
		_ = poster.PostReply(ctx, cmd, "No changed exported symbols are missing doc comments.")
		return
	}
	posted := 0
	for _, f := range findings {
		if err := poster.PostSuggestionComment(ctx, f, mr.HeadSHA); err != nil {
			// Sensitive paths / anchoring failures fall back to
			// a plain reply carrying the proposed comment.
			_ = poster.PostReply(ctx, cmd, "Proposed doc comment for `"+f.Symbol+"` ("+f.File+":"+itoa(f.Line)+"):\n\n```\n"+f.Suggestion+"\n```")
		} else {
			posted++
		}
	}
	_ = poster.PostReply(ctx, cmd, fmt.Sprintf("Posted %d docstring suggestion(s). Apply the ones you like; edit freely — they are starting points.", len(findings)))
}

// linkedIssues parses and fetches linked issues for context.
func (r *runner) linkedIssues(ctx context.Context, poster *review.PRPoster, work string, mr *MRInfo) []review.LinkedIssue {
	texts := []string{mr.Title, mr.Description}
	if msgs, err := gitLogMessages(ctx, work, mr.BaseSHA, mr.HeadSHA); err == nil {
		texts = append(texts, msgs...)
	}
	refs := review.ParseIssueRefs(texts...)
	if len(refs) == 0 {
		return nil
	}
	return poster.FetchLinkedIssues(ctx, refs)
}

// applyProviderMode applies the service provider policy to a
// base-ref repo config. Operator config wins in "service" mode;
// "none" forces deterministic-only; "repo" keeps CI behaviour.
func (r *runner) applyProviderMode(cfg *review.Config) {
	switch r.cfg.Provider.Mode {
	case ProviderModeNone:
		cfg.NoModel = true
	case ProviderModeService:
		cfg.Provider = r.cfg.providerConfig()
		if r.cfg.Provider.Tier != "" {
			cfg.Tier = r.cfg.Provider.Tier
		}
		cfg.NoModel = false
		cfg.Frontier = nil
	case ProviderModeRepo:
		// keep base-ref config as loaded
	}
}

// notifyFailure posts one failure note per head SHA (never a
// silent failure, never spam).
func (r *runner) notifyFailure(ctx context.Context, job Job, headSHA string, cause error) {
	saved, _ := r.store.LoadMRState(job.ProjectPath, job.MRIID)
	if saved.LastFailureSHA == headSHA && headSHA != "" {
		return
	}
	body := "LocalCI review failed for this MR and will retry on the next update.\n\nError: " + review.RedactSecrets(cause.Error()) + "\n\n<!-- localci-failure -->"
	if err := r.gl.PostNote(ctx, job.ProjectID, job.MRIID, body); err != nil {
		r.log.Warn("posting failure note failed", "err", err.Error())
		return
	}
	saved.LastFailureSHA = headSHA
	_ = r.store.SaveMRState(job.ProjectPath, job.MRIID, saved)
}

// prepareWorktree ensures the mirror + working copy exist and
// checks out headSHA. The working copy persists across jobs so
// the repo index stays warm.
func (r *runner) prepareWorktree(ctx context.Context, proj ProjectConfig, headSHA string) (string, error) {
	if !validSHA(headSHA) {
		return "", fmt.Errorf("invalid head SHA %q", headSHA)
	}
	mirror := r.store.mirrorDir(proj.Path)
	work := r.store.workDir(proj.Path)
	cloneURL := r.cfg.CloneURL(proj)
	if _, err := os.Stat(filepath.Join(mirror, "HEAD")); err != nil {
		if err := os.MkdirAll(filepath.Dir(mirror), 0o700); err != nil {
			return "", err
		}
		if err := r.gitAuth(ctx, "", r.cfg.cloneAuthAllowed(cloneURL), "clone", "--mirror", "--quiet", "--end-of-options", cloneURL, mirror); err != nil {
			return "", fmt.Errorf("cloning mirror: %w", err)
		}
	} else {
		if err := r.gitAuth(ctx, mirror, r.cfg.cloneAuthAllowed(cloneURL), "fetch", "--prune", "--quiet", "origin"); err != nil {
			return "", fmt.Errorf("fetching mirror: %w", err)
		}
	}
	if _, err := os.Stat(filepath.Join(work, ".git")); err != nil {
		if err := r.git(ctx, "", "clone", "--quiet", "--end-of-options", mirror, work); err != nil {
			return "", fmt.Errorf("cloning worktree: %w", err)
		}
	} else {
		if err := r.git(ctx, work, "fetch", "--quiet", "origin"); err != nil {
			return "", fmt.Errorf("fetching worktree: %w", err)
		}
	}
	if err := r.git(ctx, work, "checkout", "--quiet", "-f", headSHA); err != nil {
		return "", fmt.Errorf("checking out %s: %w", headSHA, err)
	}
	// Remove untracked leftovers from earlier jobs, preserving
	// the warm index under .localci.
	_ = r.git(ctx, work, "clean", "-fdq", "-e", ".localci")
	return work, nil
}

// git runs git with the shared gitx hardening and a scrubbed
// environment, without credentials.
func (r *runner) git(ctx context.Context, dir string, args ...string) error {
	return r.gitAuth(ctx, dir, false, args...)
}

// gitAuth is git with optional GitLab token auth. The token is
// passed via environment config (GIT_CONFIG_*), never in argv
// (visible in `ps`), never persisted in git config, never
// logged — and only when auth is true, which callers set only
// for https remotes on the configured GitLab host.
func (r *runner) gitAuth(ctx context.Context, dir string, auth bool, args ...string) error {
	gctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	full := gitx.Args(dir, args...)
	cmd := exec.CommandContext(gctx, "git", full...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.Getenv("HOME"),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
	}
	if auth && r.cfg.gitlabToken != "" {
		basic := base64.StdEncoding.EncodeToString([]byte("oauth2:" + r.cfg.gitlabToken))
		cmd.Env = append(cmd.Env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic,
		)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("git %s: %s", args[0], truncateForLog(review.RedactSecrets(string(out))))
	}
	return nil
}

// gitLogMessages returns bounded commit messages base..head.
func gitLogMessages(ctx context.Context, dir, base, head string) ([]string, error) {
	if !validSHA(base) || !validSHA(head) {
		return nil, fmt.Errorf("invalid refs")
	}
	gctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(gctx, "git", gitx.Args(dir, "log", "--format=%B%x1e", "--end-of-options", base+".."+head)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	if len(out) > 64<<10 {
		out = out[:64<<10]
	}
	var msgs []string
	for _, m := range strings.Split(string(out), "\x1e") {
		if m = strings.TrimSpace(m); m != "" {
			msgs = append(msgs, m)
		}
		if len(msgs) >= 20 {
			break
		}
	}
	return msgs, nil
}

// loadBaseContents fetches pre-change file versions for
// cross-file comparison (mirrors the CLI helper).
func loadBaseContents(dir, baseRef string, cs review.ChangeSet) map[string]string {
	base := map[string]string{}
	for _, fd := range cs.Files {
		if fd.IsNew {
			continue
		}
		if content, ok := review.BaseContent(dir, baseRef, fd.Path); ok {
			base[fd.Path] = content
		}
	}
	for _, path := range cs.DeletedFiles {
		if content, ok := review.BaseContent(dir, baseRef, path); ok {
			base[path] = content
		}
	}
	return base
}

// mergePRState unions service-persisted state into the
// walkthrough state (processed commands and dismissals are
// append-only; posted records prefer the walkthrough's).
func mergePRState(walk, saved review.PRState) review.PRState {
	for _, id := range saved.ProcessedCommands {
		if !contains(walk.ProcessedCommands, id) {
			walk.ProcessedCommands = append(walk.ProcessedCommands, id)
		}
	}
	for _, id := range saved.Dismissed {
		if !contains(walk.Dismissed, id) {
			walk.Dismissed = append(walk.Dismissed, id)
		}
	}
	if walk.HeadSHA == "" {
		walk.HeadSHA = saved.HeadSHA
	}
	return walk
}

// resolveDismissTarget mirrors the CLI helper: resolve a typed
// ID against findings persisted in PR state.
func resolveDismissTarget(state review.PRState, typed string) (review.Finding, error) {
	var findings []review.Finding
	for _, rec := range state.PostedDetails {
		findings = append(findings, review.Finding{
			ID: rec.ID, File: rec.File, Line: rec.Line, Category: rec.Category,
			Title: rec.Title, Evidence: rec.Evidence, Symbol: rec.Symbol,
		})
	}
	return review.ResolveFindingID(findings, typed)
}

func fixNoteSuffix(f review.Finding) string {
	if f.Suggestion != "" && f.SuggestionReady && review.SensitivePath(f.File) && !f.FixVerified {
		return " One-click fixes on sensitive paths require fix verification to pass first."
	}
	if f.FixNote != "" {
		return " " + f.FixNote
	}
	return ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func hasKind(cmds []review.Command, kind string) bool {
	for _, c := range cmds {
		if c.Kind == kind {
			return true
		}
	}
	return false
}
