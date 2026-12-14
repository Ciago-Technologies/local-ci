package review

import (
	"strings"
	"testing"
)

// Phase 5 M2 fixtures (plan: localci-phase5-plan.md Milestone 2).
// Compose exposure reproduces the Osier Stage 2 blocker (dev
// identity enabled + ports on all interfaces); unbounded body
// reproduces the Stage 2 unbounded-memory major. Near-miss
// fixtures are the fixed versions and must stay silent.

func m2Findings(fd FileDiff, source string) []Finding {
	var out []Finding
	for _, f := range RunRules(ChangeSet{Files: []FileDiff{fd}}) {
		if f.Source == source {
			out = append(out, f)
		}
	}
	return out
}

const composeSrc = "rule:compose/port-exposure-dev-bypass"
const bodySrc = "rule:http/unbounded-request-body"

func composeFD(content string, added ...int) FileDiff {
	fd := FileDiff{Path: "compose.yml", Content: content}
	if len(added) == 0 {
		fd.AddedLines = addedAll(content)
		return fd
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	for _, ln := range added {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: ln, Text: lines[ln-1]})
	}
	return fd
}

// Stage 2 shape: dev identity on, server port on all interfaces.
const composeStage2 = `services:
  server:
    image: osier-server
    ports:
      - "8080:8080"
    environment:
      DEV_IDENTITY: "true"
`

func TestComposeExposureStage2(t *testing.T) {
	got := m2Findings(composeFD(composeStage2), composeSrc)
	if len(got) != 1 {
		t.Fatalf("want 1 compose finding, got %+v", got)
	}
	f := got[0]
	if f.Severity != SeverityCritical || f.Line != 5 || f.Category != "other" {
		t.Fatalf("unexpected finding: %+v", f)
	}
	if !strings.Contains(f.Title, "server") || !strings.Contains(f.Title, "DEV_IDENTITY") {
		t.Fatalf("title must name service and flag: %q", f.Title)
	}
	if !strings.Contains(f.Evidence, "8080:8080") {
		t.Fatalf("evidence must cite the port line: %q", f.Evidence)
	}
	if f.ContextOnly {
		t.Fatal("port line is added; must not be ContextOnly")
	}
}

func TestComposeExposureLongSyntaxListEnv(t *testing.T) {
	content := `services:
  api:
    image: api
    ports:
      - target: 9000
        published: 9000
    environment:
      - AUTH_BYPASS=1
`
	got := m2Findings(composeFD(content), composeSrc)
	if len(got) != 1 || got[0].Line != 5 {
		t.Fatalf("want 1 finding at ports line 5, got %+v", got)
	}
}

func TestComposeExposureWildcardAndRange(t *testing.T) {
	content := `services:
  api:
    image: api
    ports:
      - "0.0.0.0:8080:8080"
      - "8000-8010:8000-8010"
    environment:
      DISABLE_AUTH: "yes"
`
	got := m2Findings(composeFD(content), composeSrc)
	if len(got) != 1 {
		t.Fatalf("one finding per exposed service, got %+v", got)
	}
}

func TestComposeExposureFlagAddedPortPreexisting(t *testing.T) {
	// Diff adds only the bypass flag line (7); the exposed port
	// was already there. The diff introduced the exposure.
	got := m2Findings(composeFD(composeStage2, 7), composeSrc)
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %+v", got)
	}
	if !got[0].ContextOnly || got[0].Line != 5 {
		t.Fatalf("anchor should be the pre-existing port line, ContextOnly: %+v", got[0])
	}
}

func TestComposeExposurePortAddedFlagPreexisting(t *testing.T) {
	got := m2Findings(composeFD(composeStage2, 5), composeSrc)
	if len(got) != 1 || got[0].ContextOnly {
		t.Fatalf("want 1 non-context finding, got %+v", got)
	}
}

func TestComposeExposureNetworkModeHost(t *testing.T) {
	content := `services:
  api:
    image: api
    network_mode: host
    environment:
      SKIP_AUTH: "on"
`
	got := m2Findings(composeFD(content), composeSrc)
	if len(got) != 1 || got[0].Line != 4 {
		t.Fatalf("want 1 finding at network_mode line, got %+v", got)
	}
}

func TestComposeExposureNearMisses(t *testing.T) {
	cases := map[string]string{
		"loopback bind": `services:
  server:
    image: s
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      DEV_IDENTITY: "true"
`,
		"ipv6 loopback bind": `services:
  server:
    image: s
    ports:
      - "[::1]:8080:8080"
    environment:
      DEV_IDENTITY: "true"
`,
		"no bypass flag": `services:
  server:
    image: s
    ports:
      - "8080:8080"
    environment:
      APP_ENV: dev
      DEBUG: "true"
`,
		"generic dev mode only": `services:
  server:
    image: s
    ports:
      - "8080:8080"
    environment:
      DEV_MODE: "true"
`,
		"flag disabled": `services:
  server:
    image: s
    ports:
      - "8080:8080"
    environment:
      DEV_IDENTITY: "false"
`,
		"expose only": `services:
  server:
    image: s
    expose:
      - "8080"
    environment:
      DEV_IDENTITY: "true"
`,
		"long syntax loopback": `services:
  server:
    image: s
    ports:
      - target: 8080
        published: 8080
        host_ip: 127.0.0.1
    environment:
      DEV_IDENTITY: "true"
`,
		"long syntax unpublished": `services:
  server:
    image: s
    ports:
      - target: 8080
    environment:
      DEV_IDENTITY: "true"
`,
		"interpolated host ip": `services:
  server:
    image: s
    ports:
      - "${HOST_IP:-127.0.0.1}:8080:8080"
    environment:
      DEV_IDENTITY: "true"
`,
		"interpolated flag value": `services:
  server:
    image: s
    ports:
      - "8080:8080"
    environment:
      DEV_IDENTITY: "${DEV_IDENTITY:-false}"
`,
		"invalid yaml": "services:\n  server: [unclosed\n",
	}
	for name, content := range cases {
		if got := m2Findings(composeFD(content), composeSrc); len(got) != 0 {
			t.Fatalf("%s: want silent, got %+v", name, got)
		}
	}
}

func TestComposeExposureUnrelatedAddedLineSilent(t *testing.T) {
	// Neither the port nor the flag line is in this diff.
	got := m2Findings(composeFD(composeStage2, 3), composeSrc)
	if len(got) != 0 {
		t.Fatalf("pre-existing exposure untouched by diff must stay silent, got %+v", got)
	}
}

func TestComposeExposureNonComposeYAML(t *testing.T) {
	fd := composeFD(composeStage2)
	fd.Path = "k8s.yaml"
	if got := m2Findings(fd, composeSrc); len(got) != 0 {
		t.Fatalf("non-compose YAML must stay silent, got %+v", got)
	}
}

func goFD(content string, added ...int) FileDiff {
	fd := FileDiff{Path: "handler.go", Content: content}
	if len(added) == 0 {
		fd.AddedLines = addedAll(content)
		return fd
	}
	lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	for _, ln := range added {
		fd.AddedLines = append(fd.AddedLines, AddedLine{Line: ln, Text: lines[ln-1]})
	}
	return fd
}

func TestUnboundedBodyGo(t *testing.T) {
	content := `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	_ = data
	_ = err
}
`
	got := m2Findings(goFD(content), bodySrc)
	if len(got) != 1 || got[0].Line != 9 || got[0].Severity != SeverityWarning || got[0].Category != "resource-leak" {
		t.Fatalf("want 1 warning at line 9, got %+v", got)
	}
	if !strings.Contains(got[0].Title, "MaxBytesReader") {
		t.Fatalf("title must carry the fix: %q", got[0].Title)
	}
}

func TestUnboundedBodyGoAliasAndIoutil(t *testing.T) {
	content := `package main

import (
	"io/ioutil"
	"net/http"
)

func Upload(w http.ResponseWriter, req *http.Request) {
	body := req.Body
	data, _ := ioutil.ReadAll(body)
	_ = data
}
`
	got := m2Findings(goFD(content), bodySrc)
	if len(got) != 1 || got[0].Line != 10 {
		t.Fatalf("want 1 finding at line 10, got %+v", got)
	}
}

func TestUnboundedBodyGoBoundedNearMisses(t *testing.T) {
	cases := map[string]string{
		"maxbytes inline": `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	_ = data
}
`,
		"maxbytes assigned first": `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	data, _ := io.ReadAll(r.Body)
	_ = data
}
`,
		"limitreader inline": `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	_ = data
}
`,
		"limitreader alias": `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	limited := io.LimitReader(r.Body, 4096)
	data, _ := io.ReadAll(limited)
	_ = data
}
`,
		"file read": `package main

import (
	"io"
	"os"
)

func Load(f *os.File) {
	data, _ := io.ReadAll(f)
	_ = data
}
`,
		"bytes reader": `package main

import (
	"bytes"
	"io"
)

func Load(b []byte) {
	data, _ := io.ReadAll(bytes.NewReader(b))
	_ = data
}
`,
	}
	for name, content := range cases {
		if got := m2Findings(goFD(content), bodySrc); len(got) != 0 {
			t.Fatalf("%s: want silent, got %+v", name, got)
		}
	}
}

func TestUnboundedBodyGoBoundInOtherFuncDoesNotSuppress(t *testing.T) {
	content := `package main

import (
	"io"
	"net/http"
)

func Bounded(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	_, _ = io.ReadAll(r.Body)
}

func Unbounded(w http.ResponseWriter, r *http.Request) {
	_, _ = io.ReadAll(r.Body)
}
`
	got := m2Findings(goFD(content), bodySrc)
	if len(got) != 1 || got[0].Line != 14 {
		t.Fatalf("want only the unbounded handler flagged at 14, got %+v", got)
	}
}

func TestUnboundedBodyGoBoundRemoved(t *testing.T) {
	// The diff removes the MaxBytesReader line; the ReadAll
	// line survives as context. Division-guard shape: the
	// removal is the evidence, the surviving read is the bug.
	content := `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(r.Body)
	_ = data
	_ = err
}
`
	fd := goFD(content, 10) // only an unrelated line is "added"
	fd.RemovedLines = []RemovedLine{
		{Line: 9, Text: "\tr.Body = http.MaxBytesReader(w, r.Body, 1<<20)", NewLineHint: 9},
	}
	got := m2Findings(fd, bodySrc)
	if len(got) != 1 || got[0].Line != 9 || !got[0].ContextOnly {
		t.Fatalf("want 1 ContextOnly finding at line 9, got %+v", got)
	}
	if !strings.Contains(got[0].Title, "removed") {
		t.Fatalf("title must name the removal: %q", got[0].Title)
	}
	// Same removal, but the bound is re-added in the new code:
	// silent.
	bounded := `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	data, err := io.ReadAll(r.Body)
	_ = data
	_ = err
}
`
	fd2 := goFD(bounded, 9)
	fd2.RemovedLines = fd.RemovedLines
	if got := m2Findings(fd2, bodySrc); len(got) != 0 {
		t.Fatalf("re-added bound must stay silent, got %+v", got)
	}
}

func TestUnboundedBodyGoNonAddedLineSilent(t *testing.T) {
	content := `package main

import (
	"io"
	"net/http"
)

func Upload(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	_ = data
}
`
	if got := m2Findings(goFD(content, 10), bodySrc); len(got) != 0 {
		t.Fatalf("read on a non-added line must stay silent, got %+v", got)
	}
}

func langFD(path, content string) FileDiff {
	return FileDiff{Path: path, Content: content, AddedLines: addedAll(content)}
}

func TestUnboundedBodyRust(t *testing.T) {
	content := `use http_body_util::BodyExt;

async fn upload(req: Request<Incoming>) -> Result<Bytes> {
    let bytes = hyper::body::to_bytes(req.into_body()).await?;
    Ok(bytes)
}

async fn collect_body(body: Incoming) -> Result<Bytes> {
    let collected = body.collect().await?;
    Ok(collected.to_bytes())
}

async fn axum_max(body: Body) -> Result<Bytes> {
    let bytes = axum::body::to_bytes(body, usize::MAX).await?;
    Ok(bytes)
}
`
	got := m2Findings(langFD("server.rs", content), bodySrc)
	if len(got) != 3 {
		t.Fatalf("want 3 Rust findings, got %+v", got)
	}
}

func TestUnboundedBodyRustNearMisses(t *testing.T) {
	content := `use http_body_util::BodyExt;

async fn bounded(body: Body) -> Result<Bytes> {
    let bytes = axum::body::to_bytes(body, 1024 * 1024).await?;
    Ok(bytes)
}

async fn limited(body: Incoming) -> Result<Bytes> {
    let body = http_body_util::Limited::new(body, 4096);
    let collected = body.collect().await?;
    Ok(collected.to_bytes())
}

fn plain_collect(items: Vec<i32>) -> Vec<i32> {
    items.into_iter().collect()
}
`
	if got := m2Findings(langFD("server.rs", content), bodySrc); len(got) != 0 {
		t.Fatalf("want silent, got %+v", got)
	}
}

func TestUnboundedBodyPython(t *testing.T) {
	content := `from flask import request

def upload():
    data = request.get_data()
    return data

async def starlette_upload(request):
    body = await request.body()
    return body

async def aiohttp_upload(request):
    data = await request.read()
    return data
`
	got := m2Findings(langFD("app.py", content), bodySrc)
	if len(got) != 3 {
		t.Fatalf("want 3 Python findings, got %+v", got)
	}
}

func TestUnboundedBodyPythonNearMisses(t *testing.T) {
	content := `from flask import Flask, request

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

def upload():
    data = request.get_data()
    return data

async def chunked(request):
    chunk = await request.content.read(8192)
    return chunk

def parsed():
    payload = request.get_json()
    return payload
`
	if got := m2Findings(langFD("app.py", content), bodySrc); len(got) != 0 {
		t.Fatalf("want silent, got %+v", got)
	}
}

func TestUnboundedBodyJS(t *testing.T) {
	content := `const getRawBody = require('raw-body');
const express = require('express');

async function handler(req, res) {
  const buf = await getRawBody(req);
  res.end(buf);
}

const app = express();
app.use(express.json({ limit: Infinity }));

function accumulate(req, res) {
  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => res.end(body));
}
`
	got := m2Findings(langFD("server.js", content), bodySrc)
	if len(got) != 3 {
		t.Fatalf("want 3 JS findings, got %+v", got)
	}
}

func TestUnboundedBodyJSNearMisses(t *testing.T) {
	content := `const getRawBody = require('raw-body');
const express = require('express');

async function handler(req, res) {
  const buf = await getRawBody(req, { limit: '1mb' });
  res.end(buf);
}

const app = express();
app.use(express.json());
app.use(express.json({ limit: '100kb' }));

function accumulate(req, res) {
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 1000000) { req.destroy(); }
  });
  req.on('end', () => res.end(body));
}
`
	if got := m2Findings(langFD("server.js", content), bodySrc); len(got) != 0 {
		t.Fatalf("want silent, got %+v", got)
	}
}
