package serve

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GitLab webhook payloads (subset). Reference:
// https://docs.gitlab.com/ee/user/project/integrations/webhook_events.html

// MREvent is a normalised merge-request webhook event.
type MREvent struct {
	ProjectPath   string
	ProjectID     int64
	IID           int
	Action        string // open | update | reopen | close | merge | ...
	State         string // opened | closed | merged
	SourceBranch  string
	TargetBranch  string
	LastCommitSHA string
}

// NoteEvent is a normalised comment webhook event.
type NoteEvent struct {
	ProjectPath  string
	ProjectID    int64
	MRIID        int
	NoteID       int64
	Body         string
	Author       string
	DiscussionID string
	System       bool
}

type gitlabProject struct {
	ID         int64  `json:"id"`
	PathWithNS string `json:"path_with_namespace"`
	WebURL     string `json:"web_url"`
}

type gitlabMREvent struct {
	ObjectKind string        `json:"object_kind"`
	Project    gitlabProject `json:"project"`
	ObjectAttr struct {
		IID          int    `json:"iid"`
		Action       string `json:"action"`
		State        string `json:"state"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		LastCommit   struct {
			ID string `json:"id"`
		} `json:"last_commit"`
	} `json:"object_attributes"`
}

type gitlabNoteEvent struct {
	ObjectKind string        `json:"object_kind"`
	Project    gitlabProject `json:"project"`
	User       struct {
		Username string `json:"username"`
	} `json:"user"`
	ObjectAttr struct {
		ID           int64  `json:"id"`
		Note         string `json:"note"`
		System       bool   `json:"system"`
		DiscussionID string `json:"discussion_id"`
		NoteableType string `json:"noteable_type"`
	} `json:"object_attributes"`
	MergeRequest *struct {
		IID int `json:"iid"`
	} `json:"merge_request"`
}

// verifyGitLabSecret constant-time-compares the X-Gitlab-Token
// header against the configured secret.
func verifyGitLabSecret(header, secret string) bool {
	if header == "" || secret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(header), []byte(secret)) == 1
}

// parseGitLabEvent decodes one webhook body. Returns (mr, nil,
// nil), (nil, note, nil), or (nil, nil, nil) for events the
// service ignores (push, issue, pipeline, ...).
func parseGitLabEvent(body []byte) (*MREvent, *NoteEvent, error) {
	var head struct {
		ObjectKind string `json:"object_kind"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return nil, nil, fmt.Errorf("decoding webhook: %w", err)
	}
	switch head.ObjectKind {
	case "merge_request":
		var ev gitlabMREvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil, nil, fmt.Errorf("decoding MR event: %w", err)
		}
		if ev.Project.PathWithNS == "" || ev.Project.ID <= 0 || ev.ObjectAttr.IID <= 0 {
			return nil, nil, fmt.Errorf("MR event missing project path/id or iid")
		}
		return &MREvent{
			ProjectPath: ev.Project.PathWithNS, ProjectID: ev.Project.ID,
			IID: ev.ObjectAttr.IID, Action: ev.ObjectAttr.Action, State: ev.ObjectAttr.State,
			SourceBranch: ev.ObjectAttr.SourceBranch, TargetBranch: ev.ObjectAttr.TargetBranch,
			LastCommitSHA: ev.ObjectAttr.LastCommit.ID,
		}, nil, nil
	case "note":
		var ev gitlabNoteEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil, nil, fmt.Errorf("decoding note event: %w", err)
		}
		if ev.ObjectAttr.NoteableType != "MergeRequest" || ev.MergeRequest == nil {
			return nil, nil, nil // comments on issues/commits/snippets: ignore
		}
		if ev.Project.PathWithNS == "" || ev.Project.ID <= 0 || ev.MergeRequest.IID <= 0 || ev.ObjectAttr.ID <= 0 {
			return nil, nil, fmt.Errorf("note event missing project path/id, MR iid or note id")
		}
		return nil, &NoteEvent{
			ProjectPath: ev.Project.PathWithNS, ProjectID: ev.Project.ID,
			MRIID: ev.MergeRequest.IID, NoteID: ev.ObjectAttr.ID,
			Body: ev.ObjectAttr.Note, Author: ev.User.Username,
			DiscussionID: ev.ObjectAttr.DiscussionID, System: ev.ObjectAttr.System,
		}, nil
	}
	return nil, nil, nil
}

// reviewableMRAction reports whether an MR event should trigger
// a review: opened/reopened/updated (new commits or metadata),
// never closed/merged.
func reviewableMRAction(ev *MREvent) bool {
	if ev.State != "" && ev.State != "opened" {
		return false
	}
	switch ev.Action {
	case "open", "reopen", "update", "":
		return true
	}
	return false
}

// MRInfo is the fresh MR state fetched from the API at job time
// (webhook payloads can be stale by the time a queued job runs).
type MRInfo struct {
	IID          int
	Title        string
	Description  string
	Author       string
	SourceBranch string
	TargetBranch string
	BaseSHA      string
	HeadSHA      string
	StartSHA     string
	State        string
	WebURL       string
}

// gitlabClient is the service's GitLab API client for MR
// metadata (posting goes through review.PRPoster).
type gitlabClient struct {
	apiBase string
	token   string
	http    *http.Client
}

func newGitLabClient(apiBase, token string) *gitlabClient {
	return &gitlabClient{
		apiBase: strings.TrimSuffix(apiBase, "/"),
		token:   token,
		http: &http.Client{
			Timeout: 30 * time.Second,
			// Never carry the token across origins on redirect.
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 0 && req.URL.Host != via[0].URL.Host {
					return fmt.Errorf("refusing cross-host redirect")
				}
				if len(via) >= 5 {
					return fmt.Errorf("too many redirects")
				}
				return nil
			},
		},
	}
}

func (g *gitlabClient) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.apiBase+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Accept", "application/json")
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitLab GET %s: HTTP %d: %s", path, resp.StatusCode, truncateForLog(string(data)))
	}
	return json.Unmarshal(data, out)
}

// FetchMR returns fresh MR metadata including diff refs.
func (g *gitlabClient) FetchMR(ctx context.Context, projectID int64, iid int) (*MRInfo, error) {
	var raw struct {
		IID          int    `json:"iid"`
		Title        string `json:"title"`
		Description  string `json:"description"`
		State        string `json:"state"`
		SourceBranch string `json:"source_branch"`
		TargetBranch string `json:"target_branch"`
		WebURL       string `json:"web_url"`
		Author       struct {
			Username string `json:"username"`
		} `json:"author"`
		DiffRefs struct {
			BaseSHA  string `json:"base_sha"`
			HeadSHA  string `json:"head_sha"`
			StartSHA string `json:"start_sha"`
		} `json:"diff_refs"`
	}
	path := fmt.Sprintf("/projects/%d/merge_requests/%d", projectID, iid)
	if err := g.get(ctx, path, &raw); err != nil {
		return nil, err
	}
	return &MRInfo{
		IID: raw.IID, Title: raw.Title, Description: raw.Description,
		Author: raw.Author.Username, SourceBranch: raw.SourceBranch,
		TargetBranch: raw.TargetBranch, BaseSHA: raw.DiffRefs.BaseSHA,
		HeadSHA: raw.DiffRefs.HeadSHA, StartSHA: raw.DiffRefs.StartSHA,
		State: raw.State, WebURL: raw.WebURL,
	}, nil
}

// ProjectPath returns path_with_namespace for a numeric project
// ID (webhook id/path binding verification).
func (g *gitlabClient) ProjectPath(ctx context.Context, projectID int64) (string, error) {
	var raw struct {
		PathWithNS string `json:"path_with_namespace"`
	}
	if err := g.get(ctx, fmt.Sprintf("/projects/%d", projectID), &raw); err != nil {
		return "", err
	}
	if raw.PathWithNS == "" {
		return "", fmt.Errorf("project %d lookup returned no path", projectID)
	}
	return raw.PathWithNS, nil
}

// Identity returns the token owner's username (for --check and
// state-author verification).
func (g *gitlabClient) Identity(ctx context.Context) (string, error) {
	var raw struct {
		Username string `json:"username"`
	}
	if err := g.get(ctx, "/user", &raw); err != nil {
		return "", err
	}
	return raw.Username, nil
}

// PostNote posts a plain MR note (failure notifications).
func (g *gitlabClient) PostNote(ctx context.Context, projectID int64, iid int, body string) error {
	payload, _ := json.Marshal(map[string]any{"body": body})
	path := fmt.Sprintf("/projects/%d/merge_requests/%d/notes", projectID, iid)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.apiBase+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 201 {
		return fmt.Errorf("posting MR note: HTTP %d: %s", resp.StatusCode, truncateForLog(string(data)))
	}
	return nil
}

// projectAPIPath escapes a numeric project id for API paths.
func projectAPIPath(id int64) string {
	return url.PathEscape(fmt.Sprintf("%d", id))
}

func truncateForLog(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
