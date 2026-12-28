package serve

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Ciago-Technologies/local-ci/internal/review"
)

// GitHub adapter (Phase 4, second adapter — registration
// pending). The webhook receiver, HMAC verification, and event
// parsing are implemented and tested; review posting reuses
// review.PRPoster GitHub paths. What remains blocked is
// operational, not technical: creating the GitHub App and
// installing it on the org needs a working org-owner account
// (Anuj's personal account is flagged; see docs/SERVE.md
// "GitHub activation"). Until then this adapter runs only when
// github.enabled is set with a manually-created webhook +
// token, and no registration is attempted by the service.

// verifyGitHubSignature checks the X-Hub-Signature-256 HMAC.
func verifyGitHubSignature(body []byte, header, secret string) bool {
	if secret == "" || !strings.HasPrefix(header, "sha256=") {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(header))
}

type githubPREvent struct {
	Action      string `json:"action"`
	PullRequest struct {
		Number int    `json:"number"`
		State  string `json:"state"`
		Title  string `json:"title"`
		Body   string `json:"body"`
		User   struct {
			Login string `json:"login"`
		} `json:"user"`
		Head struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"head"`
		Base struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"base"`
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

type githubCommentEvent struct {
	Action string `json:"action"`
	Issue  struct {
		Number      int             `json:"number"`
		PullRequest json.RawMessage `json:"pull_request"`
		User        struct {
			Login string `json:"login"`
		} `json:"user"`
	} `json:"issue"`
	Comment struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
		User struct {
			Login string `json:"login"`
		} `json:"user"`
	} `json:"comment"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

// parseGitHubEvent normalises pull_request and issue_comment
// payloads into the shared event shapes. ProjectPath carries
// owner/repo; ProjectID is unused (0) for GitHub.
func parseGitHubEvent(eventType string, body []byte) (*MREvent, *NoteEvent, error) {
	switch eventType {
	case "pull_request":
		var ev githubPREvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil, nil, fmt.Errorf("decoding pull_request event: %w", err)
		}
		if ev.Repository.FullName == "" || ev.PullRequest.Number <= 0 {
			return nil, nil, fmt.Errorf("pull_request event missing repo or number")
		}
		return &MREvent{
			ProjectPath: ev.Repository.FullName, IID: ev.PullRequest.Number,
			Action: ev.Action, State: mapGitHubState(ev.PullRequest.State),
			SourceBranch: ev.PullRequest.Head.Ref, TargetBranch: ev.PullRequest.Base.Ref,
			LastCommitSHA: ev.PullRequest.Head.SHA,
		}, nil, nil
	case "issue_comment":
		var ev githubCommentEvent
		if err := json.Unmarshal(body, &ev); err != nil {
			return nil, nil, fmt.Errorf("decoding issue_comment event: %w", err)
		}
		if len(ev.Issue.PullRequest) == 0 {
			return nil, nil, nil // plain issue comment: ignore
		}
		if ev.Action != "created" {
			return nil, nil, nil
		}
		if ev.Repository.FullName == "" || ev.Issue.Number <= 0 || ev.Comment.ID <= 0 {
			return nil, nil, fmt.Errorf("issue_comment event missing repo, PR number or comment id")
		}
		return nil, &NoteEvent{
			ProjectPath: ev.Repository.FullName, MRIID: ev.Issue.Number,
			NoteID: ev.Comment.ID, Body: ev.Comment.Body, Author: ev.Comment.User.Login,
		}, nil
	}
	return nil, nil, nil
}

func mapGitHubState(s string) string {
	if s == "open" {
		return "opened"
	}
	return s
}

// reviewableGitHubAction mirrors the GitLab action filter.
func reviewableGitHubAction(action string) bool {
	switch action {
	case "opened", "reopened", "synchronize", "ready_for_review":
		return true
	}
	return false
}

// handleGitHubWebhook authenticates and queues GitHub events.
// Reviews run through the GitLab-shaped runner only after the
// GitHub runner lands (M5); today the adapter validates,
// allowlists, and queues jobs whose Run reports the adapter as
// pending registration rather than silently dropping events.
func (s *Server) handleGitHubWebhook(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxWebhookBody))
	if err != nil {
		http.Error(w, "reading body", http.StatusBadRequest)
		return
	}
	if !verifyGitHubSignature(body, req.Header.Get("X-Hub-Signature-256"), s.cfg.githubSecret) {
		s.log.Warn("github webhook rejected: bad signature", "remote", req.RemoteAddr)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	delivery := req.Header.Get("X-GitHub-Delivery")
	if delivery != "" && s.isSeen("gh:"+delivery) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "duplicate delivery ignored"})
		return
	}
	mrEv, noteEv, err := parseGitHubEvent(req.Header.Get("X-GitHub-Event"), body)
	if err != nil {
		s.log.Warn("github webhook parse failed", "err", err.Error())
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	path := ""
	if mrEv != nil {
		path = mrEv.ProjectPath
	} else if noteEv != nil {
		path = noteEv.ProjectPath
	}
	if path == "" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (unhandled event)"})
		return
	}
	if _, ok := s.cfg.Project(path); !ok {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ignored (not allowlisted)"})
		return
	}
	// The GitHub review runner is M5 (App registration pending
	// account restoration). Events are acknowledged and logged
	// so the webhook can be wired and tested end to end; CI
	// mode remains the GitHub review path until then.
	if delivery != "" {
		s.markSeen("gh:" + delivery)
	}
	s.log.Info("github event received (adapter pending App registration; CI mode remains the GitHub path)",
		"event", req.Header.Get("X-GitHub-Event"), "repo", path)
	writeJSON(w, http.StatusOK, map[string]any{"status": "acknowledged (github adapter pending registration)"})
}

// githubTarget builds a review.PRTarget for the GitHub adapter
// (used by M5's runner; kept here so the wiring is one place).
func (s *Server) githubTarget(repo string, number int) review.PRTarget {
	return review.PRTarget{
		Platform: "github", Repo: repo, Number: number,
		APIBase: s.cfg.GitHub.APIBase, Token: s.cfg.githubToken,
		WebBase: "https://github.com/" + repo,
	}
}
