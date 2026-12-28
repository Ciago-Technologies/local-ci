package review

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Review commands (Phase 3): the PR author can drive LocalCI
// from PR/MR comments —
//
//	@localci review                 full re-review (ignore incremental state)
//	@localci explain <finding-id>   post an explanation reply
//	@localci fix <finding-id>       post/refresh the one-click suggestion
//	@localci dismiss <finding-id> [note]  add a learning, resolve the thread
//
// Commands are only honoured from the PR/MR author, are processed
// once (IDs tracked in the walkthrough state), and require the
// CI workflow to trigger on comment events (issue_comment on
// GitHub; note/MR events on GitLab) in addition to PR pushes —
// see docs/REVIEW.md for the trigger snippets.

// CommandKind values.
const (
	CmdReview    = "review"
	CmdExplain   = "explain"
	CmdFix       = "fix"
	CmdDismiss   = "dismiss"
	CmdDocstring = "docstring"
)

// PRComment is one PR/MR comment normalised across platforms.
type PRComment struct {
	ID           string // platform-scoped: "gh:<id>" / "gl:<id>"
	Author       string
	Body         string
	DiscussionID string // GitLab discussion id, when the comment is in one
	ReviewID     int64  // GitHub review-comment id (0 for issue comments)
	System       bool
}

// Command is one parsed @localci command.
type Command struct {
	Kind      string
	FindingID string
	Note      string
	Comment   PRComment
}

// commandRe is anchored to the start of a line (leading
// whitespace allowed) so quoted mentions — blockquotes, inline
// code, prose like `see "@localci review"` — never trigger.
var commandRe = regexp.MustCompile(`(?i)^[ \t]*@localci\s+(review|explain|fix|dismiss|docstring)\b[ \t]*([0-9a-f]{6,64})?[ \t]*(.*)`)

// maxCommandsPerComment caps commands honoured from one comment:
// a comment stuffed with hundreds of @localci lines must not
// amplify into hundreds of replies/actions.
const maxCommandsPerComment = 10

// ParseCommands extracts @localci commands from a comment body.
// Only author comments are honoured — the caller filters by
// author; LocalCI's own comments (markers) never parse.
func ParseCommands(c PRComment) []Command {
	if c.System || strings.Contains(c.Body, WalkthroughMarker) || strings.Contains(c.Body, "<!-- localci-") {
		return nil
	}
	var out []Command
	for _, line := range strings.Split(c.Body, "\n") {
		m := commandRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if len(out) >= maxCommandsPerComment {
			break
		}
		kind := strings.ToLower(m[1])
		cmd := Command{Kind: kind, FindingID: strings.ToLower(m[2]), Note: capNote(m[3]), Comment: c}
		if kind != CmdReview && kind != CmdDocstring && cmd.FindingID == "" {
			continue // explain/fix/dismiss need a finding id
		}
		out = append(out, cmd)
	}
	return out
}

// FetchComments lists PR/MR comments (newest last), fully
// paginated. GitHub: issue comments + review comments. GitLab:
// MR notes (system notes flagged, discussion ids attached).
func (p *PRPoster) FetchComments(ctx context.Context) ([]PRComment, error) {
	switch p.Target.Platform {
	case "github":
		var out []PRComment
		err := p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100&page=%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, page)
		}, func(data []byte) (int, error) {
			var issue []struct {
				ID   int64  `json:"id"`
				Body string `json:"body"`
				User struct {
					Login string `json:"login"`
				} `json:"user"`
			}
			if err := json.Unmarshal(data, &issue); err != nil {
				return 0, err
			}
			for _, c := range issue {
				out = append(out, PRComment{ID: "gh:" + strconv.FormatInt(c.ID, 10), Author: c.User.Login, Body: c.Body})
			}
			return len(issue), nil
		})
		if err != nil {
			return nil, fmt.Errorf("listing PR comments: %w", err)
		}
		err = p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/repos/%s/pulls/%d/comments?per_page=100&page=%d", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, page)
		}, func(data []byte) (int, error) {
			var review []struct {
				ID   int64  `json:"id"`
				Body string `json:"body"`
				User struct {
					Login string `json:"login"`
				} `json:"user"`
			}
			if err := json.Unmarshal(data, &review); err != nil {
				return 0, err
			}
			for _, c := range review {
				out = append(out, PRComment{ID: "gh:" + strconv.FormatInt(c.ID, 10), Author: c.User.Login, Body: c.Body, ReviewID: c.ID})
			}
			return len(review), nil
		})
		if err != nil {
			return nil, fmt.Errorf("listing PR review comments: %w", err)
		}
		return out, nil
	case "gitlab":
		// Discussion ids come from the discussions endpoint.
		discByNote := map[int64]string{}
		_ = p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions?per_page=100&page=%d", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID, page)
		}, func(data []byte) (int, error) {
			var discs []struct {
				ID    string `json:"id"`
				Notes []struct {
					ID int64 `json:"id"`
				} `json:"notes"`
			}
			if err := json.Unmarshal(data, &discs); err != nil {
				return 0, err
			}
			for _, d := range discs {
				for _, n := range d.Notes {
					discByNote[n.ID] = d.ID
				}
			}
			return len(discs), nil
		})
		var out []PRComment
		err := p.fetchPages(ctx, func(page int) string {
			return fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes?per_page=100&page=%d&sort=asc&order_by=created_at", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID, page)
		}, func(data []byte) (int, error) {
			var notes []struct {
				ID     int64  `json:"id"`
				Body   string `json:"body"`
				System bool   `json:"system"`
				Author struct {
					Username string `json:"username"`
				} `json:"author"`
			}
			if err := json.Unmarshal(data, &notes); err != nil {
				return 0, err
			}
			for _, n := range notes {
				out = append(out, PRComment{
					ID: "gl:" + strconv.FormatInt(n.ID, 10), Author: n.Author.Username,
					Body: n.Body, System: n.System, DiscussionID: discByNote[n.ID],
				})
			}
			return len(notes), nil
		})
		if err != nil {
			return nil, fmt.Errorf("listing MR notes: %w", err)
		}
		return out, nil
	}
	return nil, fmt.Errorf("unknown platform %q", p.Target.Platform)
}

// NewCommands filters comments to unprocessed author commands.
// Author comparison is case-insensitive (GitHub logins are
// case-insensitive; GitLab usernames are lowercase — comparing
// case-insensitively covers both). An empty PR author fails
// closed: no commands are honoured.
func NewCommands(comments []PRComment, author string, processed []string) []Command {
	if strings.TrimSpace(author) == "" {
		fmt.Fprintln(os.Stderr, "localci review: PR author unknown; ignoring @localci commands (fail closed)")
		return nil
	}
	done := map[string]bool{}
	for _, id := range processed {
		done[id] = true
	}
	var out []Command
	for _, c := range comments {
		if !strings.EqualFold(c.Author, author) {
			continue // only the PR author may drive LocalCI
		}
		if done[c.ID] {
			continue // processed, or duplicate delivery in the list
		}
		done[c.ID] = true
		out = append(out, ParseCommands(c)...)
	}
	return out
}

// PostReply posts a reply to a command comment: a review-comment
// reply on GitHub when the command was on one, a discussion note
// on GitLab when in a discussion, else a plain PR/MR comment.
func (p *PRPoster) PostReply(ctx context.Context, cmd Command, body string) error {
	body = body + "\n\n<!-- localci-reply: " + sanitizeMarkerID(cmd.Comment.ID) + " -->\n"
	switch p.Target.Platform {
	case "github":
		if cmd.Comment.ReviewID != 0 {
			url := fmt.Sprintf("%s/repos/%s/pulls/%d/comments/%d/replies", p.Target.APIBase, p.Target.repoPath(), p.Target.Number, cmd.Comment.ReviewID)
			status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
			if err != nil {
				return err
			}
			if status != 201 {
				return fmt.Errorf("replying to review comment: HTTP %d: %s", status, truncate(string(data), 300))
			}
			return nil
		}
		url := fmt.Sprintf("%s/repos/%s/issues/%d/comments", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
		status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
		if err != nil {
			return err
		}
		if status != 201 {
			return fmt.Errorf("posting reply: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	case "gitlab":
		if cmd.Comment.DiscussionID != "" {
			url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions/%s/notes", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID, neturl.PathEscape(cmd.Comment.DiscussionID))
			status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
			if err != nil {
				return err
			}
			if status != 201 {
				return fmt.Errorf("replying in discussion: HTTP %d: %s", status, truncate(string(data), 300))
			}
			return nil
		}
		url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID)
		status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{"body": body})
		if err != nil {
			return err
		}
		if status != 201 {
			return fmt.Errorf("posting reply note: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	}
	return fmt.Errorf("unknown platform %q", p.Target.Platform)
}

// PostSuggestionComment posts (or refreshes) a one-click
// suggestion for a finding as a new inline comment — the
// @localci fix action. One-click rules apply (sensitive paths
// require a verified fix; suggestions are sanitised).
func (p *PRPoster) PostSuggestionComment(ctx context.Context, f Finding, headSHA string) error {
	if f.ContextOnly {
		return fmt.Errorf("finding %s is anchored outside the diff (context-only); it cannot be posted as an inline suggestion", f.ID)
	}
	if !OneClickAllowed(f) {
		return fmt.Errorf("no one-click fix available for finding %s", f.ID)
	}
	switch p.Target.Platform {
	case "github":
		url := fmt.Sprintf("%s/repos/%s/pulls/%d/comments", p.Target.APIBase, p.Target.repoPath(), p.Target.Number)
		payload := map[string]any{
			"body": InlineBodyFor(f, "github"), "commit_id": headSHA,
			"path": f.File, "line": f.Line, "side": "RIGHT",
		}
		if f.EndLine > f.Line {
			payload["start_line"] = f.Line
			payload["line"] = f.EndLine
			payload["start_side"] = "RIGHT"
		}
		status, data, err := p.do(ctx, http.MethodPost, url, payload)
		if err != nil {
			return err
		}
		if status != 201 {
			return fmt.Errorf("posting suggestion comment: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	case "gitlab":
		anchor := f.Line
		if f.EndLine > f.Line {
			anchor = f.EndLine
		}
		baseSHA, startSHA := p.diffRefs(headSHA)
		url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID)
		status, data, err := p.do(ctx, http.MethodPost, url, map[string]any{
			"body": InlineBodyFor(f, "gitlab"),
			"position": map[string]any{
				"base_sha": baseSHA, "start_sha": startSHA, "head_sha": headSHA,
				"position_type": "text", "new_path": f.File, "new_line": anchor,
			},
		})
		if err != nil {
			return err
		}
		if status != 200 && status != 201 {
			return fmt.Errorf("posting suggestion discussion: HTTP %d: %s", status, truncate(string(data), 300))
		}
		return nil
	}
	return fmt.Errorf("unknown platform %q", p.Target.Platform)
}

// ResolveThread resolves the discussion a command was posted in,
// where the platform API allows it. GitLab: PUT discussion
// resolved=true. GitHub thread resolution needs the GraphQL API
// (thread node IDs), which the REST flow here does not use —
// reported as unsupported so the reply can say so honestly.
func (p *PRPoster) ResolveThread(ctx context.Context, cmd Command) (bool, error) {
	if p.Target.Platform == "gitlab" && cmd.Comment.DiscussionID != "" {
		return p.ResolveDiscussion(ctx, cmd.Comment.DiscussionID)
	}
	return false, nil
}

// ResolveDiscussion resolves one GitLab discussion by ID (used
// for dismissed and vanished findings).
func (p *PRPoster) ResolveDiscussion(ctx context.Context, discussionID string) (bool, error) {
	if p.Target.Platform != "gitlab" || discussionID == "" {
		return false, nil
	}
	url := fmt.Sprintf("%s/projects/%s/merge_requests/%d/discussions/%s", p.Target.APIBase, neturl.PathEscape(p.Target.Project), p.Target.IID, neturl.PathEscape(discussionID))
	status, data, err := p.do(ctx, http.MethodPut, url, map[string]any{"resolved": true})
	if err != nil {
		return false, err
	}
	if status != 200 {
		return false, fmt.Errorf("resolving discussion: HTTP %d: %s", status, truncate(string(data), 300))
	}
	return true, nil
}

// categoryWhy explains, per category, why a finding class is a
// problem — the deterministic core of @localci explain.
var categoryWhy = map[string]string{
	"sql-injection":    "Building SQL with string interpolation lets attacker-controlled input change the query's meaning (SQL injection). Parameterised queries keep data and code separate.",
	"xss":              "Inserting unescaped data into HTML lets attacker input run as markup/script in other users' browsers (cross-site scripting).",
	"nil-deref":        "Dereferencing a value that can be nil (or a map lookup without the ok check) panics at runtime when the value is absent.",
	"ignored-error":    "Discarding an error return hides failures: the code continues as if the operation succeeded, turning a loud failure into silent corruption or a later, harder-to-debug crash.",
	"race":             "Shared mutable state accessed without synchronisation is a data race: concurrent use can corrupt state or crash under load, and Go's race detector flags it.",
	"hardcoded-secret": "A credential in source code is exposed to everyone with repo access and lives in git history forever; rotate it and load it from the environment or a secret store.",
	"logic":            "The flagged logic does not do what the surrounding code intends — the evidence line produces a wrong result for some reachable input.",
	"resource-leak":    "The resource is acquired without a matching release on all paths, leaking handles/connections until the process exhausts them.",
	"api-misuse":       "The API is used outside its documented contract, which produces undefined or failing behaviour at runtime.",
	"cross-file":       "The change breaks a contract another file relies on (signature, removed symbol, or stale caller) — the breakage lands outside the diff, which is why repo context flagged it.",
	"other":            "The evidence line introduces the problem described in the finding title.",
}

// ExplainFinding renders the @localci explain reply: the claim,
// its evidence in context, and why the class of problem matters.
func ExplainFinding(f Finding, fileContent string) string {
	f = scrubFinding(f)
	var b strings.Builder
	b.WriteString(fmt.Sprintf("**[%s] %s** (`%s`, finding `%s`)\n\n", f.Severity, sanitizeMarkdownInline(f.Title), sanitizeMarkdownInline(f.Category), sanitizeMarkerID(f.ID)))
	b.WriteString(fmt.Sprintf("Location: `%s:%d` · confidence %.2f · source %s · state %s\n\n", sanitizeMarkdownInline(f.File), f.Line, f.Confidence, sanitizeMarkdownInline(f.Source), f.State))
	if why := categoryWhy[f.Category]; why != "" {
		b.WriteString("Why this matters: " + why + "\n\n")
	}
	ev := strings.TrimSpace(f.Evidence)
	b.WriteString("Evidence:\n\n" + dynamicFence(ev) + "\n" + ev + "\n" + dynamicFence(ev) + "\n")
	if fileContent != "" {
		ctxText := RedactSecrets(contextAround(fileContent, f.Line, 6))
		b.WriteString("\nContext:\n\n" + dynamicFence(ctxText) + "\n" + ctxText + "\n" + dynamicFence(ctxText) + "\n")
	}
	if f.State == StateNeedsValidation {
		b.WriteString("\nThis finding is marked needs-validation. Missing fact: " + sanitizeMarkdownInline(f.MissingFact) + "\n")
	}
	if OneClickAllowed(f) {
		b.WriteString("\nA one-click fix is available: `@localci fix " + f.ID + "`\n")
	} else if f.Suggestion != "" && f.SuggestionReady && SensitivePath(f.File) && !f.FixVerified {
		b.WriteString("\nA fix is suggested but one-click application is withheld on this sensitive path until fix verification passes.\n")
	} else if f.FixNote != "" {
		b.WriteString("\n" + sanitizeMarkdownInline(f.FixNote) + "\n")
	}
	b.WriteString("\nDisagree? `@localci dismiss " + f.ID + " <note>` teaches LocalCI to stop flagging this pattern.\n")
	return b.String()
}

// FindFinding looks a finding up by ID: exact match wins, else
// a unique prefix. An ambiguous or empty ID matches nothing.
func FindFinding(findings []Finding, id string) (Finding, bool) {
	f, err := ResolveFindingID(findings, id)
	if err != nil {
		return Finding{}, false
	}
	return f, true
}

// ResolveFindingID resolves a typed/prefix finding ID to the
// full finding. Ambiguous prefixes return an error listing the
// matches (callers must not dismiss or act on a guess), and an
// empty ID never matches.
func ResolveFindingID(findings []Finding, id string) (Finding, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" {
		return Finding{}, fmt.Errorf("empty finding ID")
	}
	for _, f := range findings {
		if f.ID == id {
			return f, nil
		}
	}
	var matches []Finding
	for _, f := range findings {
		if strings.HasPrefix(f.ID, id) {
			matches = append(matches, f)
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		return Finding{}, fmt.Errorf("finding %q not found", id)
	default:
		ids := make([]string, len(matches))
		for i, m := range matches {
			ids[i] = m.ID
		}
		return Finding{}, fmt.Errorf("finding ID %q is ambiguous; matches: %s", id, strings.Join(ids, ", "))
	}
}
