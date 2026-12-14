package review

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Kit quick re-run (5 Dec 2026, v0.14.2): T7 closed, but T2's
// verifier still truncated on qwen3.5:4b ("parsing verdict
// JSON: unexpected end of JSON input") despite num_ctx 8192.
// Measurement: T2's verifier prompt was ~2k tokens — far
// under the window — so the truncation is output-side
// (thinking tokens consuming num_predict), and T7 never
// called the verifier at all (its only model finding was
// discarded on evidence). v0.14.3 verifier discipline:
// temperature 0, think=false, short output budget,
// evidence-window prompt under a 40%-of-num_ctx token cap on
// the small tier, and an ultra-minimal verdict as last
// resort. Also: model enrichment must not escalate a
// deterministic finding's severity on the small tier.

type capturedVerifyReq struct {
	NumCtx      int
	NumPredict  int
	Temperature float64
	Think       *bool
	System      string
	User        string
	PromptChars int
}

// fakeOllamaVerify serves /api/chat; respond decides the
// content + done_reason per captured request.
func fakeOllamaVerify(t *testing.T, calls *atomic.Int32, captured *[]capturedVerifyReq,
	respond func(req capturedVerifyReq, n int) (string, string)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ollamaChatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		c := capturedVerifyReq{
			NumCtx: req.Options.NumCtx, NumPredict: req.Options.NumPredict,
			Temperature: req.Options.Temperature, Think: req.Think,
		}
		for _, m := range req.Messages {
			c.PromptChars += len(m.Content)
			if m.Role == "system" {
				c.System = m.Content
			}
			if m.Role == "user" {
				c.User += m.Content
			}
		}
		*captured = append(*captured, c)
		n := int(calls.Add(1)) - 1
		content, done := respond(c, n)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]any{"content": content},
			"done_reason":       done,
			"prompt_eval_count": 123,
			"eval_count":        45,
		})
	}))
}

func numberedFile(lines int) string {
	var b strings.Builder
	for i := 1; i <= lines; i++ {
		fmt.Fprintf(&b, "line%03d := %d\n", i, i)
	}
	return b.String()
}

func TestVerifierSmallTierPromptBudgetAndOptions(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedVerifyReq
	// Simulate a model that truncates when the prompt exceeds
	// the 40% budget. NumCtx 4096 → budget 1638 tokens
	// (6552 chars): the historical fixed 6000-char extra cap
	// alone would assemble a ~1900-token prompt and truncate,
	// so only the budget trim keeps this in bounds.
	srv := fakeOllamaVerify(t, &calls, &captured, func(req capturedVerifyReq, n int) (string, string) {
		if estTokens(req.PromptChars) > 1638 {
			return `{"verdict":"confirmed","reason":"the cited`, "length"
		}
		return `{"verdict":"confirmed","reason":"evidenced"}`, "stop"
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 4096, Tier: ModelTierSmall}
	f := Finding{File: "main.go", Line: 100, Category: "logic", Title: "bad line", Evidence: "line100 := 100"}
	extra := strings.Repeat("context-snippet-padding ", 1500) // ~36k chars
	v, err := p.VerifyWithContext(context.Background(), f, numberedFile(200), extra)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if v.Verdict != StateConfirmed {
		t.Fatalf("verdict = %q, want confirmed (prompt must fit budget)", v.Verdict)
	}
	if len(captured) != 1 {
		t.Fatalf("calls = %d, want 1 (no truncation, no repair)", len(captured))
	}
	c := captured[0]
	if estTokens(c.PromptChars) > 1638 {
		t.Errorf("prompt est tokens = %d, want ≤ 1638 (40%% of 4096)", estTokens(c.PromptChars))
	}
	if c.Temperature != 0 {
		t.Errorf("verifier temperature = %v, want 0", c.Temperature)
	}
	if c.NumPredict != 320 {
		t.Errorf("verifier num_predict = %d, want 320 (short verdict budget)", c.NumPredict)
	}
	if c.Think == nil || *c.Think {
		t.Errorf("verifier think = %v, want explicit false", c.Think)
	}
	// Evidence window ±10 around line 100: lines 90..110 in,
	// line 50 and 150 out.
	if !strings.Contains(c.User, "line090") || !strings.Contains(c.User, "line110") {
		t.Error("evidence window must include ±10 lines around the cited line")
	}
	if strings.Contains(c.User, "line050") || strings.Contains(c.User, "line150") ||
		strings.Contains(c.User, "line089") || strings.Contains(c.User, "line111") {
		t.Error("small-tier verifier window must be exactly ±10 lines (89/111 must be absent)")
	}
}

func TestVerifierMidTierKeepsWideWindow(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedVerifyReq
	srv := fakeOllamaVerify(t, &calls, &captured, func(req capturedVerifyReq, n int) (string, string) {
		return `{"verdict":"rejected","reason":"handled above"}`, "stop"
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "big", Client: srv.Client(), API: "ollama", NumCtx: 16384, Tier: ModelTierMid}
	f := Finding{File: "main.go", Line: 100, Category: "logic", Title: "bad line", Evidence: "line100 := 100"}
	v, err := p.VerifyWithContext(context.Background(), f, numberedFile(200), strings.Repeat("x", 9000))
	if err != nil {
		t.Fatal(err)
	}
	if v.Verdict != StateRejected {
		t.Fatalf("verdict = %q, want rejected", v.Verdict)
	}
	c := captured[0]
	if !strings.Contains(c.User, "line076") {
		t.Error("mid-tier verifier window should keep ±25 lines (line 76 present)")
	}
	if !strings.Contains(c.User, "context truncated for verifier budget") {
		t.Error("mid-tier extra should keep the fixed 6000-char cap note")
	}
	if c.Think == nil || *c.Think {
		t.Error("verifier think=false applies on every tier")
	}
}

func TestVerifierUltraMinimalRecovery(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedVerifyReq
	srv := fakeOllamaVerify(t, &calls, &captured, func(req capturedVerifyReq, n int) (string, string) {
		if strings.Contains(req.System, "ONLY one of these exact JSON") {
			return `{"verdict":"confirmed"}`, "stop"
		}
		// Full-schema attempts (initial + repair) truncate.
		return `{"verdict":"confirmed","reason":"the nil map read returns`, "length"
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 8192, Tier: ModelTierSmall}
	f := Finding{File: "main.go", Line: 31, Category: "nil-deref", Title: "Passing nil map to firstName", Evidence: `fmt.Println(firstName(nil, "u1"))`}
	v, err := p.VerifyWithContext(context.Background(), f, numberedFile(40), "EXTRA-MARKER chunk text")
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if v.Verdict != StateConfirmed {
		t.Fatalf("verdict = %q, want confirmed via ultra-minimal recovery", v.Verdict)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("calls = %d, want 3 (initial + repair + ultra-minimal)", got)
	}
	mini := captured[2]
	if mini.NumPredict != 64 {
		t.Errorf("ultra-minimal num_predict = %d, want 64", mini.NumPredict)
	}
	if strings.Contains(mini.User, "EXTRA-MARKER") {
		t.Error("ultra-minimal attempt must drop the change/context block (evidence window only)")
	}
}

func TestVerifierAllAttemptsTruncatedFailsSafe(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedVerifyReq
	srv := fakeOllamaVerify(t, &calls, &captured, func(req capturedVerifyReq, n int) (string, string) {
		return `{"verdict":"confi`, "length"
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 8192, Tier: ModelTierSmall}
	f := Finding{File: "main.go", Line: 31, Category: "nil-deref", Title: "x", Evidence: "y"}
	_, err := p.Verify(context.Background(), f, numberedFile(40))
	if err == nil || !strings.Contains(err.Error(), "parsing verdict JSON") {
		t.Fatalf("err = %v, want parsing verdict JSON failure (caller degrades to needs-validation)", err)
	}
}

func TestVerifierDebugLogRedacted(t *testing.T) {
	var calls atomic.Int32
	var captured []capturedVerifyReq
	secret := "sk-live-1234567890abcdef"
	srv := fakeOllamaVerify(t, &calls, &captured, func(req capturedVerifyReq, n int) (string, string) {
		return `{"verdict":"confirmed","reason":"key ` + secret + ` is hardcoded"}`, "stop"
	})
	defer srv.Close()
	var buf bytes.Buffer
	p := &HTTPProvider{BaseURL: srv.URL + "/v1", Model: "qwen3.5:4b", Client: srv.Client(), API: "ollama", NumCtx: 8192, Tier: ModelTierSmall, Debug: true, debugOut: &buf}
	f := Finding{File: "main.go", Line: 9, Category: "hardcoded-secret", Title: "Hardcoded secret", Evidence: `const apiKey = "` + secret + `"`}
	if _, err := p.Verify(context.Background(), f, "package main\nconst apiKey = \""+secret+"\"\n"); err != nil {
		t.Fatal(err)
	}
	log := buf.String()
	for _, want := range []string{"prompt_est_tokens=", "prompt_eval_count=123", "eval_count=45", "finish=stop", "resp_preview="} {
		if !strings.Contains(log, want) {
			t.Errorf("debug log missing %q\nlog: %s", want, log)
		}
	}
	if strings.Contains(log, secret) {
		t.Errorf("debug log leaked a secret value\nlog: %s", log)
	}
}

func TestJudgeSmallTierSeverityEnrichmentCap(t *testing.T) {
	det := Finding{File: "main.go", Line: 24, Category: "nil-deref", Severity: SeverityWarning, Confidence: 0.90,
		Title: "Pointer from map lookup dereferenced without ok check", Evidence: "u := users[id]", Source: "rule:nil-deref/map-index-deref", State: StateConfirmed}
	model := Finding{File: "main.go", Line: 24, Category: "nil-deref", Severity: SeverityCritical, Confidence: 0.95,
		Title: "Nil map dereference", Evidence: "u := users[id]", Suggestion: "u, ok := users[id]", Source: "model", State: StateConfirmed}
	detKeys := map[string]bool{dedupeKey(det): true}

	small := DefaultConfig() // tier small
	kept, _, _ := JudgeDetailed([]Finding{det, model}, small, detKeys, nil)
	if len(kept) != 1 {
		t.Fatalf("kept = %d, want 1 merged finding", len(kept))
	}
	if kept[0].Severity != SeverityWarning {
		t.Errorf("small tier: severity = %v, want warning (rule-owned; model must not escalate)", kept[0].Severity)
	}
	if kept[0].Suggestion != "u, ok := users[id]" {
		t.Errorf("small tier: suggestion = %q, want model fix preserved", kept[0].Suggestion)
	}
	if kept[0].Confidence != 0.95 {
		t.Errorf("small tier: confidence = %v, want 0.95 (confidence enrichment allowed)", kept[0].Confidence)
	}

	mid := DefaultConfig()
	mid.Tier = ModelTierMid
	kept, _, _ = JudgeDetailed([]Finding{det, model}, mid, detKeys, nil)
	if len(kept) != 1 || kept[0].Severity != SeverityCritical {
		t.Errorf("mid tier: severity = %v, want critical (cap is small-tier only)", kept[0].Severity)
	}

	// Model-only critical on small tier still caps to warning.
	kept, _, _ = JudgeDetailed([]Finding{model}, small, map[string]bool{}, nil)
	if len(kept) != 1 || kept[0].Severity != SeverityWarning {
		t.Errorf("model-only small: severity = %v, want warning", kept[0].Severity)
	}
}
