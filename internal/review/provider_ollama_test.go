package review

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Kit re-run (5 Dec 2026): the verifier still truncated on
// qwen3.5:4b despite the v0.14.1 repair retry. Root cause:
// Ollama's OpenAI-compatible /v1 endpoint ignores num_ctx, so
// prompts truncate to the server default context and the repair
// re-sends an oversized prompt. The provider must use Ollama's
// native /api/chat with options.num_ctx for Ollama endpoints,
// and leave OpenAI-compatible endpoints untouched.

type capturedOllamaReq struct {
	Path    string
	NumCtx  int
	NumPred int
	Format  string
	Stream  bool
	Think   *bool
	System  string
}

func fakeOllama(t *testing.T, calls *atomic.Int32, captured *[]capturedOllamaReq, responses []string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ollamaChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		system := ""
		if len(req.Messages) > 0 {
			system = req.Messages[0].Content
		}
		*captured = append(*captured, capturedOllamaReq{
			Path: r.URL.Path, NumCtx: req.Options.NumCtx,
			NumPred: req.Options.NumPredict, Format: req.Format, Stream: req.Stream,
			Think: req.Think, System: system,
		})
		n := int(calls.Add(1)) - 1
		if n >= len(responses) {
			n = len(responses) - 1
		}
		content := responses[n]
		done := "stop"
		if strings.HasSuffix(content, "\x00length") {
			content = strings.TrimSuffix(content, "\x00length")
			done = "length"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":     map[string]any{"content": content},
			"done_reason": done,
		})
	}))
}

func TestOllamaNativeChatSendsNumCtx(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedOllamaReq
	srv := fakeOllama(t, &calls, &captured, []string{
		`{"verdict":"confirmed","reason":"the guard` + "\x00length",
		`{"verdict":"confirmed","reason":"guard removed, division reachable"}`,
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 8192}
	f := Finding{File: "pricing.go", Line: 4, Category: "logic", Title: "division by zero", Evidence: "return total / count"}
	v, err := p.Verify(context.Background(), f, "package main\n\nfunc Average(total int, count int) int {\n\treturn total / count\n}\n")
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if v.Verdict != StateConfirmed {
		t.Errorf("verdict = %q, want confirmed (repair over native API)", v.Verdict)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("calls = %d, want 2 (original + repair)", got)
	}
	for i, c := range captured {
		if c.Path != "/api/chat" {
			t.Errorf("call %d path = %q, want /api/chat (native, not /v1)", i, c.Path)
		}
		if c.NumCtx != 8192 {
			t.Errorf("call %d num_ctx = %d, want 8192", i, c.NumCtx)
		}
		if c.NumPred <= 0 || c.NumPred >= c.NumCtx {
			t.Errorf("call %d num_predict = %d, want 0 < n < num_ctx", i, c.NumPred)
		}
		if c.Format != "json" {
			t.Errorf("call %d format = %q, want json", i, c.Format)
		}
		if c.Stream {
			t.Errorf("call %d stream = true, want false", i)
		}
	}
}

func TestOllamaAutoDetectAndOpenAIUnaffected(t *testing.T) {
	if !isOllamaURL("http://localhost:11434/v1") || !isOllamaURL("http://127.0.0.1:11434/v1") {
		t.Error("default Ollama loopback URL must auto-detect")
	}
	if isOllamaURL("https://api.openai.com/v1") || isOllamaURL("http://localhost:1234/v1") {
		t.Error("non-Ollama URLs must not auto-detect as Ollama")
	}
	// OpenAI path: no options field, /chat/completions endpoint.
	var sawPath string
	var sawOptions bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawPath = r.URL.Path
		var raw map[string]any
		_ = json.NewDecoder(r.Body).Decode(&raw)
		_, sawOptions = raw["options"]
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"content": `{"findings":[]}`}, "finish_reason": "stop"}},
		})
	}))
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	if _, err := p.Review(context.Background(), ReviewRequest{Chunk: testChunk()}); err != nil {
		t.Fatal(err)
	}
	if sawPath != "/chat/completions" {
		t.Errorf("openai path = %q, want /chat/completions", sawPath)
	}
	if sawOptions {
		t.Error("openai request must not carry Ollama options")
	}
}

func TestProviderConfigNumCtxTierDefaults(t *testing.T) {
	cfg, err := parseConfig([]byte("provider:\n  model: qwen3.5:4b\ntier: small\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.NumCtx != 8192 {
		t.Errorf("small tier num_ctx = %d, want 8192", cfg.Provider.NumCtx)
	}
	cfg, err = parseConfig([]byte("provider:\n  model: some-32b\n  num_ctx: 32768\n  api: ollama\n"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.NumCtx != 32768 || cfg.Provider.API != "ollama" {
		t.Errorf("explicit num_ctx/api not honoured: %+v", cfg.Provider)
	}
	if _, err := parseConfig([]byte("provider:\n  api: bogus\n"), "test"); err == nil {
		t.Error("unknown provider api must be rejected")
	}
}

// v0.14.4: small-tier structured calls (discovery, summary,
// docstring) must send think=false — the v0.14.3 quick re-run
// showed think=default burning the full 2048-token budget on
// reasoning before any JSON (finish=length, empty responses).
// Mid tier keeps the server default (no think field).
func TestSmallTierStructuredCallsThinkOff(t *testing.T) {
	run := func(tier string) []capturedOllamaReq {
		var calls atomic.Int32
		var captured []capturedOllamaReq
		srv := fakeOllama(t, &calls, &captured, []string{
			`{"findings":[]}`,
			`{"summary":"Adds a helper."}`,
			`{"doc":"// LookupUser returns the user name."}`,
			`{"verdict":"confirmed","reason":"evidenced"}`,
			`{"verdict":"confirmed","reason":"evidenced"}`,
		})
		defer srv.Close()
		p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 8192, Tier: tier}
		if _, err := p.Review(context.Background(), ReviewRequest{Chunk: testChunk()}); err != nil {
			t.Fatalf("tier %s Review: %v", tier, err)
		}
		if _, err := p.SummarizeFile(context.Background(), FileSummaryRequest{Path: "main.go", DiffText: "+x"}); err != nil {
			t.Fatalf("tier %s SummarizeFile: %v", tier, err)
		}
		if _, err := p.Docstring(context.Background(), DocstringRequest{Symbol: Symbol{Name: "LookupUser"}, Language: "go", Signature: "func LookupUser() string", Body: "func LookupUser() string { return \"\" }"}); err != nil {
			t.Fatalf("tier %s Docstring: %v", tier, err)
		}
		f := Finding{File: "main.go", Line: 31, Category: "nil-deref", Title: "nil map", Evidence: "firstName(nil)"}
		if _, err := p.VerifyFramed(context.Background(), f, kitSeedMain, "", FramingRefute); err != nil {
			t.Fatalf("tier %s VerifyFramed refute: %v", tier, err)
		}
		if _, err := p.VerifyFramed(context.Background(), f, kitSeedMain, "", FramingConfirm); err != nil {
			t.Fatalf("tier %s VerifyFramed confirm: %v", tier, err)
		}
		return captured
	}

	small := run(ModelTierSmall)
	if len(small) != 5 {
		t.Fatalf("small tier calls = %d, want 5", len(small))
	}
	for i, c := range small {
		if c.Think == nil || *c.Think {
			t.Errorf("small call %d think = %v, want false (structured calls must not burn budget on reasoning)", i, c.Think)
		}
	}
	// Framings must actually differ on the wire.
	if small[3].System == small[4].System {
		t.Error("refute and confirm framings sent identical system prompts")
	}
	if !strings.Contains(small[3].System, "DISPROVE") || !strings.Contains(small[4].System, "CONFIRM") {
		t.Errorf("framing prompts swapped or missing: refute=%q confirm=%q", small[3].System[:40], small[4].System[:40])
	}

	mid := run(ModelTierMid)
	for i, c := range mid[:3] {
		if c.Think != nil {
			t.Errorf("mid structured call %d think = %v, want unset (server default)", i, *c.Think)
		}
	}
	// Verifier calls keep think=false on every tier (v0.14.3).
	for i, c := range mid[3:] {
		if c.Think == nil || *c.Think {
			t.Errorf("mid verifier call %d think = %v, want false", i, c.Think)
		}
	}
}
