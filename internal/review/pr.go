package review

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// WalkthroughMarker identifies the summary comment LocalCI owns.
const WalkthroughMarker = "<!-- localci-review -->"

// PostedRecord is the persisted detail of one posted finding:
// enough to fuzzy-match it after ID-scheme upgrades, to show it
// as resolved when it stops reproducing, and to resolve its
// GitLab thread.
type PostedRecord struct {
	ID           string `json:"id"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	Category     string `json:"category"`
	Title        string `json:"title,omitempty"`
	Severity     string `json:"severity,omitempty"`
	Evidence     string `json:"evidence,omitempty"` // redacted
	Symbol       string `json:"symbol,omitempty"`
	DiscussionID string `json:"discussion_id,omitempty"` // GitLab
}

// PRState is stored inside the walkthrough comment so re-runs can
// review incrementally and skip already-posted findings.
type PRState struct {
	HeadSHA string   `json:"head_sha"`
	Posted  []string `json:"posted"` // finding IDs already posted inline
	// PostedDetails carries per-finding detail for Posted IDs
	// (fuzzy matching, resolved detection, thread resolution).
	PostedDetails []PostedRecord `json:"posted_details,omitempty"`
	// ReviewState is the review state posted last run, so a
	// stale REQUEST_CHANGES can be superseded.
	ReviewState string `json:"review_state,omitempty"`
	// ProcessedCommands holds comment IDs whose @localci
	// commands have been handled (idempotency, Phase 3).
	ProcessedCommands []string `json:"processed_commands,omitempty"`
	// Dismissed holds finding IDs dismissed via @localci dismiss
	// in CI, where the learnings file cannot be committed back.
	Dismissed []string `json:"dismissed,omitempty"`
}

// maxStateIDs caps each ID list in the persisted walkthrough
// state (most recent kept), so the state comment stays well
// under platform comment-size limits on long-lived PRs.
const maxStateIDs = 500

// maxStateBytes caps the marshalled state JSON; oldest Posted
// IDs are dropped first when even the per-list caps overflow it.
const maxStateBytes = 40000

// AddProcessedCommand records a comment ID once (a comment with
// several commands, or a redelivery, must not grow duplicates).
func AddProcessedCommand(st *PRState, id string) {
	if id == "" {
		return
	}
	for _, existing := range st.ProcessedCommands {
		if existing == id {
			return
		}
	}
	st.ProcessedCommands = keepRecent(append(st.ProcessedCommands, id), maxStateIDs)
}

func keepRecent(ids []string, n int) []string {
	if len(ids) <= n {
		return ids
	}
	return append([]string{}, ids[len(ids)-n:]...)
}

// pruneState caps the state lists to their most recent entries.
// Posted order is append order (oldest first), so pruning keeps
// the tail.
func pruneState(st PRState) PRState {
	st.Posted = keepRecent(st.Posted, maxStateIDs)
	st.ProcessedCommands = keepRecent(st.ProcessedCommands, maxStateIDs)
	st.Dismissed = keepRecent(st.Dismissed, maxStateIDs)
	if len(st.PostedDetails) > maxStateIDs {
		st.PostedDetails = append([]PostedRecord{}, st.PostedDetails[len(st.PostedDetails)-maxStateIDs:]...)
	}
	for len(st.PostedDetails) > 0 {
		data, _ := json.Marshal(st)
		if len(data) <= maxStateBytes {
			break
		}
		st.PostedDetails = st.PostedDetails[1:]
	}
	for len(st.Posted) > 0 {
		data, _ := json.Marshal(st)
		if len(data) <= maxStateBytes {
			break
		}
		st.Posted = st.Posted[1:]
	}
	return st
}

// recordOf converts a finding to its persisted posted record.
func recordOf(f Finding, discussionID string) PostedRecord {
	f = scrubFinding(f)
	return PostedRecord{
		ID: f.ID, File: f.File, Line: f.Line, Category: f.Category,
		Title: f.Title, Severity: string(f.Severity), Evidence: f.Evidence,
		Symbol: f.Symbol, DiscussionID: discussionID,
	}
}

// findingOf converts a posted record back to a finding (for
// resolved display and ID resolution).
func (r PostedRecord) findingOf() Finding {
	sev, _ := ParseSeverity(r.Severity)
	if sev == "" {
		sev = SeverityWarning
	}
	return Finding{
		ID: r.ID, File: r.File, Line: r.Line, Category: r.Category,
		Title: r.Title, Severity: sev, Evidence: r.Evidence,
		Symbol: r.Symbol, State: StateConfirmed, Source: "model",
	}
}

// matchesRecord reports whether a finding is the same issue as a
// posted record: exact ID, or fuzzy file+category+evidence
// (the ID-scheme upgrade path — pre-Batch-B IDs hashed the line
// number, so a line shift changed the ID but not the issue).
func matchesRecord(f Finding, r PostedRecord) bool {
	if f.ID != "" && f.ID == r.ID {
		return true
	}
	if f.File != r.File || f.Category != r.Category {
		return false
	}
	if normalizeCode(f.Evidence) == "" || normalizeCode(f.Evidence) != normalizeCode(r.Evidence) {
		return false
	}
	if r.Symbol != "" && f.Symbol != "" && r.Symbol != f.Symbol {
		return false
	}
	return true
}

// ResolvedFindings returns previously posted findings that no
// longer reproduce in the current finding set.
func ResolvedFindings(prev PRState, current []Finding) []Finding {
	var out []Finding
	for _, r := range prev.PostedDetails {
		found := false
		for _, f := range current {
			if matchesRecord(f, r) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, r.findingOf())
		}
	}
	return out
}

func stateMarker(st PRState) string {
	data, _ := json.Marshal(pruneState(st))
	return "<!-- localci-state: " + string(data) + " -->"
}

func parseState(body string) (PRState, bool) {
	// Parse the LAST state marker: model/repo text rendered
	// earlier in the comment could contain a forged marker, but
	// LocalCI appends its real marker last.
	idx := strings.LastIndex(body, "<!-- localci-state: ")
	if idx < 0 {
		return PRState{}, false
	}
	rest := body[idx+len("<!-- localci-state: "):]
	end := strings.Index(rest, " -->")
	if end < 0 {
		return PRState{}, false
	}
	var st PRState
	if json.Unmarshal([]byte(rest[:end]), &st) != nil {
		return PRState{}, false
	}
	return pruneState(st), true
}

// InlineBody renders one inline review comment (GitHub flavour).
func InlineBody(f Finding) string {
	return InlineBodyFor(f, "github")
}

// InlineBodyFor renders one inline review comment for a platform.
// Confirmed findings with an evidence-checked suggestion
// (SuggestionReady) get a one-click suggestion block: GitHub's
// ```suggestion fence, or GitLab's ```suggestion:-N+0 form
// (N = lines above the anchored line the suggestion replaces).
func InlineBodyFor(f Finding, platform string) string {
	f = scrubFinding(f)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**[%s] %s** (`%s`, confidence %.2f)\n\n", f.Severity, sanitizeMarkdownInline(f.Title), sanitizeMarkdownInline(f.Category), f.Confidence))
	if f.Evidence != "" {
		ev := strings.TrimSpace(f.Evidence)
		fence := dynamicFence(ev)
		b.WriteString(fence + "\n" + ev + "\n" + fence + "\n")
	}
	if OneClickAllowed(f) {
		b.WriteString("\n" + SuggestionBlock(f, platform) + "\n")
		if f.FixVerified {
			b.WriteString("\n✅ " + sanitizeMarkdownInline(f.FixNote) + "\n")
		}
	} else if f.Suggestion != "" && f.SuggestionReady && f.State == StateConfirmed && SensitivePath(f.File) && !f.FixVerified {
		// Sensitive paths get one-click fixes only after fix
		// verification passes; unverified model output must not
		// be one click away from auth/payment/crypto code.
		note := "One-click fix withheld: this is a sensitive path and the suggested fix has not passed fix verification."
		if f.FixNote != "" {
			note += " " + sanitizeMarkdownInline(f.FixNote)
		}
		b.WriteString("\n_" + note + "_\n")
	} else if f.FixNote != "" {
		b.WriteString("\n_" + sanitizeMarkdownInline(f.FixNote) + "_\n")
	}
	if f.State == StateNeedsValidation {
		b.WriteString("\n_Needs validation: " + sanitizeMarkdownInline(f.MissingFact) + "_\n")
	}
	b.WriteString("\n<!-- localci-finding: " + sanitizeMarkerID(f.ID) + " -->\n")
	return b.String()
}

// SuggestionBlock renders the platform's committable-suggestion
// fence for a finding. Multi-line suggestions (EndLine > Line)
// replace the whole Line..EndLine range. Returns "" when the
// suggestion fails the size/fence sanitiser.
func SuggestionBlock(f Finding, platform string) string {
	sugg, ok := sanitizeSuggestion(f.Suggestion)
	if !ok {
		return ""
	}
	sugg = RedactSecrets(sugg)
	if platform == "gitlab" {
		above := 0
		if f.EndLine > f.Line {
			above = f.EndLine - f.Line
		}
		return fmt.Sprintf("```suggestion:-%d+0\n%s\n```", above, sugg)
	}
	return "```suggestion\n" + sugg + "\n```"
}

// PRTarget identifies a PR/MR to post to.
type PRTarget struct {
	Platform string // "github" | "gitlab"
	Repo     string // owner/repo (github)
	Number   int    // PR number (github)
	Project  string // project id or path (gitlab)
	IID      int    // MR iid (gitlab)
	APIBase  string
	Token    string
	// WebBase is the repo web URL (for walkthrough file links):
	// https://github.com/owner/repo or the GitLab project URL.
	WebBase string
}

var (
	githubRepoRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$`)
	digitsRe     = regexp.MustCompile(`^[0-9]+$`)
)

// validWebBase reports whether a web base URL is safe to embed
// in markdown links (https, or http on loopback).
func validWebBase(raw string) bool {
	return raw != "" && validateAPIBase(raw) == nil
}

// DetectPRTarget reads CI environment for PR mode. API bases are
// validated (https, http only for loopback) and platform IDs are
// numeric/format-validated before any token-bearing request is
// built from them: CI env values must not be able to redirect
// the token to another host or path.
func DetectPRTarget() (PRTarget, error) {
	if os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("GITHUB_TOKEN") != "" {
		repo := os.Getenv("GITHUB_REPOSITORY")
		num := 0
		if ref := os.Getenv("GITHUB_REF"); strings.HasPrefix(ref, "refs/pull/") {
			parts := strings.Split(ref, "/")
			if len(parts) >= 3 {
				num, _ = strconv.Atoi(parts[2])
			}
		}
		if num == 0 {
			if p := os.Getenv("GITHUB_EVENT_PATH"); p != "" {
				if data, err := readBoundedFile(p, 4<<20, false); err == nil {
					var ev struct {
						PullRequest struct {
							Number int `json:"number"`
						} `json:"pull_request"`
						Issue struct {
							Number      int             `json:"number"`
							PullRequest json.RawMessage `json:"pull_request"`
						} `json:"issue"`
					}
					if json.Unmarshal(data, &ev) == nil {
						num = ev.PullRequest.Number
						// issue_comment events carry the PR under
						// issue.number, with issue.pull_request
						// present only when the issue is a PR.
						if num == 0 && len(ev.Issue.PullRequest) > 0 {
							num = ev.Issue.Number
						}
					}
				}
			}
		}
		token := os.Getenv("GITHUB_TOKEN")
		if repo == "" || num == 0 || token == "" {
			return PRTarget{}, fmt.Errorf("GitHub PR mode needs GITHUB_REPOSITORY, a pull_request ref/event, and GITHUB_TOKEN")
		}
		if !githubRepoRe.MatchString(repo) || strings.Contains(repo, "..") {
			return PRTarget{}, fmt.Errorf("GITHUB_REPOSITORY %q is not a valid owner/repo", repo)
		}
		if num < 0 {
			return PRTarget{}, fmt.Errorf("pull request number %d is invalid", num)
		}
		base := os.Getenv("LOCALCI_GITHUB_API")
		if base == "" {
			base = "https://api.github.com"
		}
		if err := validateAPIBase(base); err != nil {
			return PRTarget{}, err
		}
		web := os.Getenv("GITHUB_SERVER_URL")
		if web == "" {
			web = "https://github.com"
		}
		webBase := ""
		if validWebBase(web) {
			webBase = strings.TrimSuffix(web, "/") + "/" + repo
		}
		return PRTarget{Platform: "github", Repo: repo, Number: num, APIBase: strings.TrimSuffix(base, "/"), Token: token, WebBase: webBase}, nil
	}
	if iid := os.Getenv("CI_MERGE_REQUEST_IID"); iid != "" {
		if !digitsRe.MatchString(iid) {
			return PRTarget{}, fmt.Errorf("CI_MERGE_REQUEST_IID %q is not numeric", iid)
		}
		n, _ := strconv.Atoi(iid)
		project := os.Getenv("CI_PROJECT_ID")
		if !digitsRe.MatchString(project) {
			return PRTarget{}, fmt.Errorf("CI_PROJECT_ID %q is not numeric", project)
		}
		token := os.Getenv("LOCALCI_GITLAB_TOKEN")
		if token == "" {
			return PRTarget{}, fmt.Errorf("GitLab MR mode needs LOCALCI_GITLAB_TOKEN (CI_JOB_TOKEN cannot post notes — verified 2026-12-02)")
		}
		base := os.Getenv("CI_API_V4_URL")
		if base == "" {
			base = "https://gitlab.com/api/v4"
		}
		if err := validateAPIBase(base); err != nil {
			return PRTarget{}, err
		}
		webBase := os.Getenv("CI_PROJECT_URL")
		if !validWebBase(webBase) {
			webBase = ""
		}
		return PRTarget{Platform: "gitlab", Project: project, IID: n, APIBase: strings.TrimSuffix(base, "/"), Token: token, WebBase: webBase}, nil
	}
	return PRTarget{}, fmt.Errorf("--pr needs a GitHub Actions pull_request context or a GitLab MR pipeline")
}

// repoPath returns the URL-escaped owner/repo path segments.
func (t PRTarget) repoPath() string {
	owner, repo, ok := strings.Cut(t.Repo, "/")
	if !ok {
		return url.PathEscape(t.Repo)
	}
	return url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

// PRPoster posts review results to a PR/MR.
type PRPoster struct {
	Target PRTarget
	Client *http.Client
	// Dir is the repo checkout, used to validate walkthrough
	// state (HeadSHA reachability). Empty skips reachability.
	Dir string
	// IncrementalLines, when set, holds the added lines of the
	// incremental slice (previous head..HEAD). Findings are
	// always computed over the full PR diff; the slice only
	// prioritises which inline comments are new.
	IncrementalLines map[string]map[int]bool
	// Warnings collects non-fatal posting problems (e.g. a
	// failed GitLab approve) for the CLI to surface.
	Warnings []string
	// DiffBaseSHA / DiffStartSHA are the MR diff refs used for
	// GitLab discussion positions. CI mode leaves them empty
	// (CI_MERGE_REQUEST_DIFF_BASE_SHA is read instead); the
	// serve service sets them from the MR's diff_refs.
	DiffBaseSHA  string
	DiffStartSHA string
	// Author is the PR/MR author login, when the caller knows
	// it. FetchState refuses walkthrough state when the token
	// identity IS the author (personal token): the author could
	// forge the state marker (dismissals, processed commands,
	// incremental base) in a comment of their own.
	Author string

	identity        string
	identityFetched bool
	identityErr     error
}

// client returns the token-bearing HTTP client: same-host-only
// redirects are enforced even on injected clients (a redirect
// must never carry the token to another origin).
func (p *PRPoster) client() *http.Client {
	if p.Client != nil {
		c := *p.Client
		if c.CheckRedirect == nil {
			c.CheckRedirect = sameHostRedirect
		}
		return &c
	}
	return &http.Client{Timeout: 60 * time.Second, CheckRedirect: sameHostRedirect}
}

func (p *PRPoster) do(ctx context.Context, method, rawURL string, body any) (int, []byte, error) {
	status, _, data, err := p.doH(ctx, method, rawURL, body)
	return status, data, err
}

// doH is do plus response headers (pagination Link headers).
func (p *PRPoster) doH(ctx context.Context, method, rawURL string, body any) (int, http.Header, []byte, error) {
	// Defence in depth: token-bearing requests only ever go to
	// the validated API base host over https (loopback http for
	// tests).
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, nil, nil, err
	}
	base, err := url.Parse(p.Target.APIBase)
	if err != nil || base.Host == "" {
		return 0, nil, nil, fmt.Errorf("invalid API base %q", p.Target.APIBase)
	}
	if !strings.EqualFold(u.Hostname(), base.Hostname()) {
		return 0, nil, nil, fmt.Errorf("refusing token-bearing request to non-API host %s", u.Host)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname())) {
		return 0, nil, nil, fmt.Errorf("refusing token-bearing request over %s to %s", u.Scheme, u.Host)
	}
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if p.Target.Platform == "github" {
		req.Header.Set("Authorization", "Bearer "+p.Target.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
	} else {
		req.Header.Set("Authorization", "Bearer "+p.Target.Token)
	}
	resp, err := p.client().Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, resp.Header, data, err
}

// maxPages caps paginated fetches (20 pages x 100 = 2000 items).
const maxPages = 20

// fetchPages GETs a paginated list endpoint fully: it follows
// Link rel="next" headers when present and otherwise stops at
// the first short page, capped at maxPages.
func (p *PRPoster) fetchPages(ctx context.Context, urlForPage func(page int) string, parse func(data []byte) (int, error)) error {
	for page := 1; page <= maxPages; page++ {
		status, header, data, err := p.doH(ctx, http.MethodGet, urlForPage(page), nil)
		if err != nil {
			return err
		}
		if status != 200 {
			return fmt.Errorf("HTTP %d: %s", status, truncate(string(data), 200))
		}
		n, err := parse(data)
		if err != nil {
			return err
		}
		next := false
		for _, link := range header.Values("Link") {
			if strings.Contains(link, `rel="next"`) {
				next = true
			}
		}
		if !next && n < 100 {
			return nil
		}
		if n == 0 {
			return nil
		}
	}
	return nil
}

// fetchIdentity resolves the token's own login/username once
// (cached). Walkthrough state is only trusted from comments
// authored by this identity: any PR participant can post a
// comment containing the walkthrough marker, so author-blind
// state parsing would let a stranger forge dismissals or a
// fake incremental base.
func (p *PRPoster) fetchIdentity(ctx context.Context) (string, error) {
	if p.identityFetched {
		return p.identity, p.identityErr
	}
	p.identityFetched = true
	status, data, err := p.do(ctx, http.MethodGet, p.Target.APIBase+"/user", nil)
	if err != nil {
		p.identityErr = err
		return "", err
	}
	if status != 200 {
		p.identityErr = fmt.Errorf("fetching token identity: HTTP %d: %s", status, truncate(string(data), 200))
		return "", p.identityErr
	}
	var user struct {
		Login    string `json:"login"`
		Username string `json:"username"`
	}
	if err := json.Unmarshal(data, &user); err != nil {
		p.identityErr = err
		return "", err
	}
	p.identity = user.Login
	if p.identity == "" {
		p.identity = user.Username
	}
	if p.identity == "" {
		p.identityErr = fmt.Errorf("token identity response has no login/username")
		return "", p.identityErr
	}
	return p.identity, nil
}

// FetchState reads the existing walkthrough state, if any.
//
// Trust rules: state is accepted only from a walkthrough comment
// authored by the token's own identity (anyone can post a marker
// comment). When the identity cannot be fetched, existing state
// is ignored and the review starts fresh. A stored HeadSHA must
// be a 40-hex commit reachable in this checkout, otherwise the
// incremental base is dropped (full re-diff) while the rest of
// the verified state is kept.
func (p *PRPoster) FetchState(ctx context.Context) (PRState, string, error) {
	identity, err := p.fetchIdentity(ctx)
	if err != nil {
		// Fail closed: no identity, no trusted state.
		p.Warnings = append(p.Warnings, "could not resolve token identity; ignoring prior walkthrough state (use a dedicated bot/project token for trusted state)")
		return PRState{}, "", nil
	}
	author := p.Author
	if author == "" {
		if meta, merr := p.FetchPRMeta(ctx); merr == nil {
			author = meta.Author
		}
	}
	if author != "" && strings.EqualFold(identity, author) {
		// Personal token: state authored by "us" is equally
		// authorable by the PR author, so it proves nothing.
		// Ignore it (full re-review, no forged dismissals) and
		// warn: a dedicated bot/project token restores state.
		p.Warnings = append(p.Warnings, "token identity equals the PR/MR author (personal token); ignoring walkthrough state — use a dedicated bot/project token so state cannot be forged by the author")
		return PRState{}, "", nil
	}
	var found PRState
	var foundID string
	// Fully paginated (cap 20 pages): on busy PRs the
	// walkthrough can sit beyond the first pages, and losing it
	// would reset incremental state every run.
	switch p.Target.Platform {
	case "github":
		err := p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100&page=%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, page)
		}, func(data []byte) (int, error) {
			var comments []struct {
				ID   int64  `json:"id"`
				Body string `json:"body"`
				User struct {
					Login string `json:"login"`
				} `json:"user"`
			}
			if err := json.Unmarshal(data, &comments); err != nil {
				return 0, err
			}
			for _, c := range comments {
				if c.User.Login == identity && strings.Contains(c.Body, WalkthroughMarker) {
					// Keep the most recent own walkthrough.
					found, _ = parseState(c.Body)
					foundID = strconv.FormatInt(c.ID, 10)
				}
			}
			return len(comments), nil
		})
		if err != nil {
			return PRState{}, "", fmt.Errorf("listing PR comments: %w", err)
		}
	case "gitlab":
		err := p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes?per_page=100&page=%d", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID, page)
		}, func(data []byte) (int, error) {
			var notes []struct {
				ID     int64  `json:"id"`
				Body   string `json:"body"`
				Author struct {
					Username string `json:"username"`
				} `json:"author"`
			}
			if err := json.Unmarshal(data, &notes); err != nil {
				return 0, err
			}
			for _, n := range notes {
				if n.Author.Username == identity && strings.Contains(n.Body, WalkthroughMarker) {
					found, _ = parseState(n.Body)
					foundID = strconv.FormatInt(n.ID, 10)
				}
			}
			return len(notes), nil
		})
		if err != nil {
			return PRState{}, "", fmt.Errorf("listing MR notes: %w", err)
		}
	}
	if foundID == "" {
		return PRState{}, "", nil
	}
	if found.HeadSHA != "" && (!is40Hex(found.HeadSHA) || (p.Dir != "" && !commitReachable(p.Dir, found.HeadSHA))) {
		// Forged/stale incremental base: re-diff from the PR
		// base instead of trusting it.
		found.HeadSHA = ""
	}
	return pruneState(found), foundID, nil
}

// FetchPRMeta reads the PR/MR title, body and author (for
// pre-merge checks and @localci command authorisation).
func (p *PRPoster) FetchPRMeta(ctx context.Context) (PRMeta, error) {
	switch p.Target.Platform {
	case "github":
		url := fmt.Sprintf("%s/repos/%s/pulls/%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
		status, data, err := p.do(ctx, http.MethodGet, url, nil)
		if err != nil {
			return PRMeta{}, err
		}
		if status != 200 {
			return PRMeta{}, fmt.Errorf("fetching PR: HTTP %d: %s", status, truncate(string(data), 200))
		}
		var pr struct {
			Title string `json:"title"`
			Body  string `json:"body"`
			User  struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if err := json.Unmarshal(data, &pr); err != nil {
			return PRMeta{}, err
		}
		return PRMeta{Title: pr.Title, Body: pr.Body, Author: pr.User.Login}, nil
	case "gitlab":
		url := fmt.Sprintf("%s/projects/%s/merge_requests/%d", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID)
		status, data, err := p.do(ctx, http.MethodGet, url, nil)
		if err != nil {
			return PRMeta{}, err
		}
		if status != 200 {
			return PRMeta{}, fmt.Errorf("fetching MR: HTTP %d: %s", status, truncate(string(data), 200))
		}
		var mr struct {
			Title       string `json:"title"`
			Description string `json:"description"`
			Author      struct {
				Username string `json:"username"`
			} `json:"author"`
		}
		if err := json.Unmarshal(data, &mr); err != nil {
			return PRMeta{}, err
		}
		return PRMeta{Title: mr.Title, Body: mr.Description, Author: mr.Author.Username}, nil
	}
	return PRMeta{}, fmt.Errorf("unknown platform %q", p.Target.Platform)
}

// FetchBaseSHA returns the PR/MR base commit SHA from the platform
// API. Comment-triggered runs (issue_comment) have no
// GITHUB_BASE_REF, so the base must come from the API. The SHA is
// validated as 40-hex before use as a git ref.
func (p *PRPoster) FetchBaseSHA(ctx context.Context) (string, error) {
	var sha string
	switch p.Target.Platform {
	case "github":
		url := fmt.Sprintf("%s/repos/%s/pulls/%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
		status, data, err := p.do(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		if status != 200 {
			return "", fmt.Errorf("fetching PR base: HTTP %d: %s", status, truncate(string(data), 200))
		}
		var pr struct {
			Base struct {
				SHA string `json:"sha"`
			} `json:"base"`
		}
		if err := json.Unmarshal(data, &pr); err != nil {
			return "", err
		}
		sha = pr.Base.SHA
	case "gitlab":
		url := fmt.Sprintf("%s/projects/%s/merge_requests/%d", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID)
		status, data, err := p.do(ctx, http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		if status != 200 {
			return "", fmt.Errorf("fetching MR base: HTTP %d: %s", status, truncate(string(data), 200))
		}
		var mr struct {
			DiffRefs struct {
				BaseSHA string `json:"base_sha"`
			} `json:"diff_refs"`
		}
		if err := json.Unmarshal(data, &mr); err != nil {
			return "", err
		}
		sha = mr.DiffRefs.BaseSHA
	default:
		return "", fmt.Errorf("unknown platform %q", p.Target.Platform)
	}
	if !is40Hex(sha) {
		return "", fmt.Errorf("platform returned invalid base SHA %q", sha)
	}
	return sha, nil
}

// linkBase returns the walkthrough file-link prefix for a head
// SHA, or "" when the web base is unknown.
func (p *PRPoster) linkBase(headSHA string) string {
	if p.Target.WebBase == "" || headSHA == "" {
		return ""
	}
	if p.Target.Platform == "gitlab" {
		return p.Target.WebBase + "/-/blob/" + headSHA
	}
	return p.Target.WebBase + "/blob/" + headSHA
}

// markerRecord is one existing inline comment carrying a
// localci-finding marker, parsed for idempotent posting.
type markerRecord struct {
	ID           string
	File         string
	Category     string
	Evidence     string
	DiscussionID string
}

var (
	findingMarkerRe = regexp.MustCompile(`<!-- localci-finding: ([0-9a-fA-F]+) -->`)
	inlineHeaderRe  = regexp.MustCompile("\\*\\*\\[[^\\]]+\\][^*]*\\*\\* \\(`([^`]+)`")
)

// parseInlineMarker extracts the finding ID, category and
// evidence from an inline comment body LocalCI posted earlier.
func parseInlineMarker(body string) (markerRecord, bool) {
	m := findingMarkerRe.FindStringSubmatch(body)
	if m == nil {
		return markerRecord{}, false
	}
	rec := markerRecord{ID: strings.ToLower(m[1])}
	if cm := inlineHeaderRe.FindStringSubmatch(body); cm != nil {
		rec.Category = cm[1]
	}
	if idx := strings.Index(body, "```\n"); idx >= 0 {
		rest := body[idx+4:]
		if end := strings.Index(rest, "\n```"); end >= 0 {
			rec.Evidence = rest[:end]
		}
	}
	return rec, true
}

func (m markerRecord) matches(f Finding) bool {
	if m.ID == f.ID {
		return true
	}
	return m.File == f.File && m.Category == f.Category && m.Evidence != "" &&
		normalizeCode(m.Evidence) == normalizeCode(f.Evidence)
}

// fetchMarkers lists existing own inline comments carrying
// finding markers (GitHub review comments / GitLab
// discussions), fully paginated. Only the token identity's own
// comments count — a stranger's marker must not suppress a
// finding. Identity failure yields no markers (posted-state
// dedupe still applies).
func (p *PRPoster) fetchMarkers(ctx context.Context) []markerRecord {
	identity, err := p.fetchIdentity(ctx)
	if err != nil {
		return nil
	}
	var out []markerRecord
	switch p.Target.Platform {
	case "github":
		_ = p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/repos/%s/pulls/%d/comments?per_page=100&page=%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, page)
		}, func(data []byte) (int, error) {
			var comments []struct {
				Body string `json:"body"`
				Path string `json:"path"`
				User struct {
					Login string `json:"login"`
				} `json:"user"`
			}
			if err := json.Unmarshal(data, &comments); err != nil {
				return 0, err
			}
			for _, c := range comments {
				if !strings.EqualFold(c.User.Login, identity) {
					continue
				}
				if rec, ok := parseInlineMarker(c.Body); ok {
					rec.File = c.Path
					out = append(out, rec)
				}
			}
			return len(comments), nil
		})
	case "gitlab":
		_ = p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions?per_page=100&page=%d", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID, page)
		}, func(data []byte) (int, error) {
			var discs []struct {
				ID    string `json:"id"`
				Notes []struct {
					Body   string `json:"body"`
					Author struct {
						Username string `json:"username"`
					} `json:"author"`
					Position *struct {
						NewPath string `json:"new_path"`
					} `json:"position"`
				} `json:"notes"`
			}
			if err := json.Unmarshal(data, &discs); err != nil {
				return 0, err
			}
			for _, d := range discs {
				for _, n := range d.Notes {
					if !strings.EqualFold(n.Author.Username, identity) {
						continue
					}
					if rec, ok := parseInlineMarker(n.Body); ok {
						rec.DiscussionID = d.ID
						if n.Position != nil {
							rec.File = n.Position.NewPath
						}
						out = append(out, rec)
					}
				}
			}
			return len(discs), nil
		})
	}
	return out
}

// fetchPrevReview returns the token identity's latest GitHub
// review state (mapped to COMMENT/REQUEST_CHANGES/APPROVE) and
// its review ID, for superseding stale REQUEST_CHANGES when the
// persisted state predates ReviewState tracking.
func (p *PRPoster) fetchPrevReview(ctx context.Context) (string, int64) {
	if p.Target.Platform != "github" {
		return "", 0
	}
	identity, err := p.fetchIdentity(ctx)
	if err != nil {
		return "", 0
	}
	state := ""
	var id int64
	_ = p.fetchPages(ctx, func(page int) string {
		return fmt.Sprintf("%s/repos/%s/pulls/%d/reviews?per_page=100&page=%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, page)
	}, func(data []byte) (int, error) {
		var reviews []struct {
			ID    int64  `json:"id"`
			State string `json:"state"`
			User  struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		if err := json.Unmarshal(data, &reviews); err != nil {
			return 0, err
		}
		for _, r := range reviews {
			if !strings.EqualFold(r.User.Login, identity) {
				continue
			}
			switch r.State {
			case "CHANGES_REQUESTED":
				state, id = "REQUEST_CHANGES", r.ID
			case "APPROVED":
				state, id = "APPROVE", r.ID
			case "COMMENTED":
				state, id = "COMMENT", r.ID
			}
		}
		return len(reviews), nil
	})
	return state, id
}

// dismissReview dismisses a stale GitHub review (best effort).
func (p *PRPoster) dismissReview(ctx context.Context, reviewID int64) {
	url := fmt.Sprintf("%s/repos/%s/pulls/%d/reviews/%d/dismissals", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, reviewID)
	status, data, err := p.do(ctx, http.MethodPut, url, map[string]any{"message": "Superseded by a newer LocalCI review."})
	if err != nil || status != 200 {
		p.Warnings = append(p.Warnings, fmt.Sprintf("could not dismiss stale review %d (HTTP %d: %s)", reviewID, status, truncate(string(data), 200)))
	}
}

// upsertWalkthrough creates or updates the walkthrough comment.
func (p *PRPoster) upsertWalkthrough(ctx context.Context, res Result, st PRState, walkthroughID string) error {
	body := WalkthroughBodyLinked(res, st, p.linkBase(res.HeadSHA))
	switch p.Target.Platform {
	case "github":
		if walkthroughID != "" {
			url := fmt.Sprintf("%s/repos/%s/issues/comments/%s", p.Target.APIBase, p.Target.repoPath(), url.PathEscape(walkthroughID))
			status, data, err := p.do(ctx, http.MethodPatch, url, map[string]any{"body": body})
			if err != nil {
				return err
			}
			if status != 200 {
				return fmt.Errorf("updating walkthrough: HTTP %d: %s", status, truncate(string(data), 300))
			}
			return nil
		}
		url := fmt.Sprintf("%s/repos/%s/issues/%d/comments", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
		status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
		if err != nil {
			return err
		}
		if status != 201 {
			return fmt.Errorf("creating walkthrough: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	case "gitlab":
		if walkthroughID != "" {
			url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes/%s", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID, url.PathEscape(walkthroughID))
			status, data, err := p.do(ctx, http.MethodPut, url, map[string]any{"body": body})
			if err != nil {
				return err
			}
			if status != 200 {
				return fmt.Errorf("updating walkthrough note: HTTP %d: %s", status, truncate(string(data), 300))
			}
			return nil
		}
		url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID)
		status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
		if err != nil {
			return err
		}
		if status != 201 {
			return fmt.Errorf("creating walkthrough note: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	}
	return fmt.Errorf("unknown platform %q", p.Target.Platform)
}

// diffRefs resolves the (base, start) SHAs for GitLab
// discussion positions: explicit poster fields (serve mode)
// win; CI mode falls back to CI_MERGE_REQUEST_DIFF_BASE_SHA;
// the head SHA is the last resort (GitLab accepts it only when
// the diff is single-commit, so callers should set the fields).
func (p *PRPoster) diffRefs(headSHA string) (base, start string) {
	base = p.DiffBaseSHA
	start = p.DiffStartSHA
	if base == "" {
		base = os.Getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA")
	}
	if start == "" {
		start = base
	}
	if base == "" {
		base = headSHA
	}
	if start == "" {
		start = base
	}
	return base, start
}

// Post publishes inline comments for new findings and upserts
// the walkthrough. Posting is idempotent: a finding counts as
// already posted when its ID is in the persisted state, when a
// persisted record fuzzy-matches it, or when an existing own
// inline comment carries its marker — so a walkthrough failure
// after a successful review post never duplicates comments on
// re-run. GitLab successes are recorded per finding (and
// persisted on mid-loop failure). Findings from earlier runs
// that no longer reproduce are resolved (GitLab threads
// resolved; the walkthrough lists them as resolved). Returns
// the new state to persist.
func (p *PRPoster) Post(ctx context.Context, res Result, prev PRState, walkthroughID string) (PRState, error) {
	markers := p.fetchMarkers(ctx)
	postedIDs := map[string]bool{}
	for _, id := range prev.Posted {
		postedIDs[id] = true
	}
	isPosted := func(f Finding) bool {
		if postedIDs[f.ID] {
			return true
		}
		for _, r := range prev.PostedDetails {
			if matchesRecord(f, r) {
				return true
			}
		}
		for _, m := range markers {
			if m.matches(f) {
				return true
			}
		}
		return false
	}
	discussionFor := func(f Finding) string {
		for _, r := range prev.PostedDetails {
			if matchesRecord(f, r) && r.DiscussionID != "" {
				return r.DiscussionID
			}
		}
		for _, m := range markers {
			if m.matches(f) {
				return m.DiscussionID
			}
		}
		return ""
	}

	// Vanished findings: resolve GitLab threads; the walkthrough
	// lists them as resolved (GitHub threads are left in place —
	// thread resolution there needs GraphQL node IDs).
	resolved := ResolvedFindings(prev, res.Findings)
	res.ResolvedFindings = resolved
	if p.Target.Platform == "gitlab" {
		for _, rf := range resolved {
			if disc := discussionFor(rf); disc != "" {
				if _, err := p.ResolveDiscussion(ctx, disc); err != nil {
					p.Warnings = append(p.Warnings, "resolving vanished finding thread: "+err.Error())
				}
			}
		}
	}

	var fresh []Finding
	for _, f := range res.Findings {
		if !isPosted(f) {
			fresh = append(fresh, f)
		}
	}
	// Findings anchored outside the diff (ContextOnly) cannot be
	// posted inline — GitHub/GitLab reject positions outside the
	// diff. They still appear in the walkthrough table.
	var inline []Finding
	for _, f := range fresh {
		if !f.ContextOnly {
			inline = append(inline, f)
		}
	}
	// Incremental slice prioritises new inline comments; the
	// full-diff findings set above is authoritative either way.
	if p.IncrementalLines != nil {
		sort.SliceStable(inline, func(i, j int) bool {
			ii := p.IncrementalLines[inline[i].File][inline[i].Line]
			jj := p.IncrementalLines[inline[j].File][inline[j].Line]
			return ii && !jj
		})
	}

	// New state skeleton: posted = findings still present that
	// have been (or are about to be) posted. Resolved findings
	// drop out, so a regression that reintroduces one posts it
	// again.
	details := map[string]PostedRecord{}
	var postedOrder []string
	recordPosted := func(f Finding, discussionID string) {
		if _, ok := details[f.ID]; !ok {
			postedOrder = append(postedOrder, f.ID)
		}
		details[f.ID] = recordOf(f, discussionID)
	}
	for _, f := range res.Findings {
		if isPosted(f) {
			recordPosted(f, discussionFor(f))
		}
	}
	buildState := func() PRState {
		st := PRState{
			HeadSHA:           res.HeadSHA,
			Posted:            append([]string{}, postedOrder...),
			ProcessedCommands: prev.ProcessedCommands,
			// Dismissed: keep prior dismissals, and resolved
			// findings' IDs are dropped from Posted above so a
			// reappearing issue posts again — unless it was
			// dismissed, in which case Dismissed still covers
			// it by ID. (Keep the list as-is; the pipeline
			// suppresses dismissed IDs before Post sees them.)
			Dismissed: prev.Dismissed,
		}
		for _, id := range postedOrder {
			st.PostedDetails = append(st.PostedDetails, details[id])
		}
		return pruneState(st)
	}

	newState := res.ReviewState
	if newState == "" {
		newState = "COMMENT"
	}
	prevReviewState := prev.ReviewState
	var prevReviewID int64
	if p.Target.Platform == "github" && prevReviewState == "" {
		prevReviewState, prevReviewID = p.fetchPrevReview(ctx)
	}
	supersede := prevReviewState == "REQUEST_CHANGES" && newState != "REQUEST_CHANGES"

	switch p.Target.Platform {
	case "github":
		if len(inline) > 0 || newState != "COMMENT" || supersede {
			type comment struct {
				Path      string `json:"path"`
				Line      int    `json:"line"`
				StartLine int    `json:"start_line,omitempty"`
				Side      string `json:"side,omitempty"`
				StartSide string `json:"start_side,omitempty"`
				Body      string `json:"body"`
			}
			var comments []comment
			for _, f := range inline {
				c := comment{Path: f.File, Line: f.Line, Side: "RIGHT", Body: InlineBodyFor(f, "github")}
				if f.EndLine > f.Line {
					c.StartLine = f.Line
					c.StartSide = "RIGHT"
					c.Line = f.EndLine
				}
				comments = append(comments, c)
			}
			body := reviewBody(res, newState, supersede)
			url := fmt.Sprintf("%s/repos/%s/pulls/%d/reviews", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
			post := func(ev string) (int, []byte, error) {
				return p.do(ctx, http.MethodPost, url, map[string]any{
					"event": ev, "body": body, "comments": comments,
				})
			}
			status, data, err := post(newState)
			if err != nil {
				return prev, err
			}
			if status != 200 && status != 201 {
				// GitHub rejects APPROVE / REQUEST_CHANGES from
				// the PR author (422). Fall back to COMMENT so
				// the findings still land.
				if newState != "COMMENT" && status == 422 {
					status, data, err = post("COMMENT")
					if err != nil {
						return prev, err
					}
				}
				if status != 200 && status != 201 {
					return prev, fmt.Errorf("creating PR review: HTTP %d: %s", status, truncate(string(data), 300))
				}
			}
			for _, f := range inline {
				recordPosted(f, "")
			}
			if supersede && prevReviewID > 0 {
				p.dismissReview(ctx, prevReviewID)
			}
		}
	case "gitlab":
		headSHA := res.HeadSHA
		baseSHA, startSHA := p.diffRefs(headSHA)
		for _, f := range inline {
			anchor := f.Line
			if f.EndLine > f.Line {
				anchor = f.EndLine // suggestion:-N+0 counts up from the anchor
			}
			url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID)
			status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{
				"body": InlineBodyFor(f, "gitlab"),
				"position": map[string]any{
					"base_sha": baseSHA, "start_sha": startSHA, "head_sha": headSHA,
					"position_type": "text", "new_path": f.File, "new_line": anchor,
				},
			})
			if err != nil || (status != 200 && status != 201) {
				// Persist partial state so a re-run does not
				// duplicate the findings already posted (the
				// marker check covers it too).
				st := buildState()
				st.ReviewState = newState
				_ = p.upsertWalkthrough(ctx, res, st, walkthroughID)
				if err != nil {
					return st, err
				}
				return st, fmt.Errorf("creating MR discussion: HTTP %d: %s", status, truncate(string(data), 300))
			}
			discID := ""
			var disc struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(data, &disc) == nil {
				discID = disc.ID
			}
			recordPosted(f, discID)
		}
		if newState == "APPROVE" {
			// GitLab approval is opt-in only (approve_when_clean);
			// a failed approve (e.g. author cannot approve own
			// MR) is logged but never fails the posting.
			url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/approve", p.Target.APIBase, url.PathEscape(p.Target.Project), p.Target.IID)
			status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{})
			if err != nil {
				p.Warnings = append(p.Warnings, "approving MR failed: "+err.Error())
			} else if status != 200 && status != 201 {
				p.Warnings = append(p.Warnings, fmt.Sprintf("approving MR failed: HTTP %d: %s", status, truncate(string(data), 300)))
			}
		}
	}
	// Context-only fresh findings are walkthrough-only; record
	// them as posted so they are not reprocessed as new.
	for _, f := range fresh {
		if f.ContextOnly {
			recordPosted(f, "")
		}
	}
	st := buildState()
	st.ReviewState = newState
	if err := p.upsertWalkthrough(ctx, res, st, walkthroughID); err != nil {
		// The review/discussions already landed; marker-based
		// idempotency makes the re-run safe. Retry once.
		if err2 := p.upsertWalkthrough(ctx, res, st, walkthroughID); err2 != nil {
			return st, err
		}
	}
	return st, nil
}

// reviewBody renders the GitHub review body. REQUEST_CHANGES and
// COMMENT reviews always carry one, so a superseding review is
// never an empty shell.
func reviewBody(res Result, state string, supersede bool) string {
	var b strings.Builder
	b.WriteString("LocalCI review: " + res.Summary + "\n")
	if supersede {
		b.WriteString("\nThis review supersedes the earlier requested changes: the findings that blocked the PR no longer reproduce on the full PR diff.\n")
	}
	if len(res.ResolvedFindings) > 0 {
		b.WriteString(fmt.Sprintf("\n%d previously reported finding(s) resolved.\n", len(res.ResolvedFindings)))
	}
	b.WriteString("\nSee the LocalCI walkthrough comment for the full findings table, checks and change summary.")
	return b.String()
}
