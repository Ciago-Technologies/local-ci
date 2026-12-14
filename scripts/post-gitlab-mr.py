#!/usr/bin/env python3
"""Post a LocalCI diff as a GitLab merge-request note.

Reads localci-diff.md (written by examples/gitlab-ci.yml) and posts
it to $CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/
$CI_MERGE_REQUEST_IID/notes.

Token: $LOCALCI_GITLAB_TOKEN (a project/personal access token with
the `api` scope, sent as a Bearer token) is preferred. Verified live
on 2026-12-02: a plain $CI_JOB_TOKEN gets HTTP 401 from the notes
endpoint — GitLab job tokens cannot create MR notes. $CI_JOB_TOKEN
is still tried as a fallback so the failure stays visible in the
job log instead of silent.

Hardening (Batch A): the API base must be https (http only for
loopback), project/MR ids must be numeric, path segments are
quoted, and redirects to a different host (or https downgrades)
are refused so the token can never be bounced elsewhere.

Best-effort: exits 0 even when posting fails, so a comment failure
never hides the diff (which is already in the job log) or changes
the job outcome. Prints a clear message either way.
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


class SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects that leave the original host or downgrade
    https to http — the Authorization header must never travel."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        orig = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)

        def hostport(u):
            port = u.port or (443 if u.scheme == "https" else 80)
            return ((u.hostname or "").lower(), port)

        if hostport(new) != hostport(orig):
            raise urllib.error.HTTPError(
                newurl, code, "refusing cross-host redirect", headers, fp
            )
        if orig.scheme == "https" and new.scheme != "https" and new.hostname not in LOOPBACK_HOSTS:
            raise urllib.error.HTTPError(
                newurl, code, "refusing https downgrade redirect", headers, fp
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def valid_api_base(api: str) -> bool:
    try:
        u = urllib.parse.urlparse(api)
    except ValueError:
        return False
    if not u.hostname or u.username or u.password or u.query or u.fragment:
        return False
    if u.scheme == "https":
        return True
    if u.scheme == "http" and u.hostname in LOOPBACK_HOSTS:
        return True
    return False


def main() -> int:
    mr = os.environ.get("CI_MERGE_REQUEST_IID", "")
    project = os.environ.get("CI_PROJECT_ID", "")
    if not mr or not project:
        print("LocalCI: not a merge request pipeline — no MR comment to post.")
        return 0
    if not mr.isdigit() or not project.isdigit():
        print("LocalCI: CI_PROJECT_ID / CI_MERGE_REQUEST_IID are not numeric — refusing to post.")
        return 0
    api = os.environ.get("CI_API_V4_URL", "https://gitlab.com/api/v4")
    if not valid_api_base(api):
        print("LocalCI: CI_API_V4_URL is not a valid https API base — refusing to post.")
        return 0
    token = os.environ.get("LOCALCI_GITLAB_TOKEN", "")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        token = os.environ.get("CI_JOB_TOKEN", "")
        if not token:
            print("LocalCI: no LOCALCI_GITLAB_TOKEN or CI_JOB_TOKEN — cannot post MR comment.")
            return 0
        headers["JOB-TOKEN"] = token
    try:
        with open("localci-diff.md", encoding="utf-8") as f:
            body = f.read()
    except OSError as e:
        print(f"LocalCI: could not read localci-diff.md: {e}")
        return 0
    url = "{}/projects/{}/merge_requests/{}/notes".format(
        api.rstrip("/"),
        urllib.parse.quote(project, safe=""),
        urllib.parse.quote(mr, safe=""),
    )
    payload = json.dumps({"body": body}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(SameHostRedirectHandler())
    try:
        with opener.open(req, timeout=30) as resp:
            print(f"LocalCI: posted MR comment (HTTP {resp.status})")
    except urllib.error.HTTPError as e:
        print(f"LocalCI: could not post MR comment (HTTP {e.code}); the diff is in the job log.")
    except Exception as e:  # network / DNS / timeout — never fail the job
        print(f"LocalCI: could not post MR comment ({e}); the diff is in the job log.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
