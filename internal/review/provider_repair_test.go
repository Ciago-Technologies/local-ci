package review

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Kit Tests 2/7 (5 Dec 2026, qwen3.5:4b): truncated model JSON
// ("unexpected end of JSON input") dropped one findings chunk
// and every verifier verdict. chatJSON must repair-retry once
// and succeed; if the repair also truncates, the original
// fail-safe (parse error) stands.

// scriptedModel returns responses[i] per call (last repeats).
func scriptedModel(t *testing.T, calls *atomic.Int32, responses []string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1)) - 1
		if n >= len(responses) {
			n = len(responses) - 1
		}
		content := responses[n]
		finish := "stop"
		if strings.HasSuffix(content, "\x00length") {
			content = strings.TrimSuffix(content, "\x00length")
			finish = "length"
		}
		resp := map[string]any{
			"choices": []any{map[string]any{
				"message":       map[string]any{"content": content},
				"finish_reason": finish,
			}},
		}
		data, _ := json.Marshal(resp)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}))
}

func testChunk() Chunk {
	return Chunk{
		File:       "main.go",
		AddedLines: []int{2},
		Text:       "1: package main\n2: var x = 1 / 0\n",
	}
}

func TestReviewRepairsTruncatedJSON(t *testing.T) {
	var calls atomic.Int32
	srv := scriptedModel(t, &calls, []string{
		`{"findings":[{"line":2,"severity":"critical","confidence":0.9,"category":"logic","title":"div zero","evidence":"var x = 1 / 0"` + "\x00length",
		`{"findings":[{"line":2,"severity":"critical","confidence":0.9,"category":"logic","title":"div zero","evidence":"var x = 1 / 0"}]}`,
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	findings, err := p.Review(context.Background(), ReviewRequest{Chunk: testChunk()})
	if err != nil {
		t.Fatalf("Review failed after repair: %v", err)
	}
	if len(findings) != 1 || findings[0].Line != 2 {
		t.Fatalf("findings = %+v, want the repaired finding", findings)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2 (original + one repair)", got)
	}
}

func TestReviewTruncatedTwiceFailsSafe(t *testing.T) {
	var calls atomic.Int32
	srv := scriptedModel(t, &calls, []string{
		`{"findings":[{"line":2,` + "\x00length",
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	_, err := p.Review(context.Background(), ReviewRequest{Chunk: testChunk()})
	if err == nil || !strings.Contains(err.Error(), "parsing findings JSON") {
		t.Fatalf("err = %v, want parsing findings JSON failure", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("model calls = %d, want exactly 2 (bounded: one repair)", got)
	}
}

func TestVerifyRepairsTruncatedJSON(t *testing.T) {
	var calls atomic.Int32
	srv := scriptedModel(t, &calls, []string{
		`{"verdict":"confirmed","reason":"the guard` + "\x00length",
		`{"verdict":"confirmed","reason":"guard removed, division reachable"}`,
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	f := Finding{File: "pricing.go", Line: 4, Category: "logic", Title: "division by zero", Evidence: "return total / count"}
	v, err := p.Verify(context.Background(), f, "package main\n\nfunc Average(total int, count int) int {\n\treturn total / count\n}\n")
	if err != nil {
		t.Fatalf("Verify failed after repair: %v", err)
	}
	if v.Verdict != StateConfirmed {
		t.Errorf("verdict = %q, want confirmed", v.Verdict)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("model calls = %d, want 2 (original + one repair)", got)
	}
}

func TestValidJSONSkipsRepair(t *testing.T) {
	var calls atomic.Int32
	srv := scriptedModel(t, &calls, []string{
		`{"findings":[]}`,
	})
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "m", Client: srv.Client()}
	findings, err := p.Review(context.Background(), ReviewRequest{Chunk: testChunk()})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("findings = %+v, want none", findings)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("model calls = %d, want 1 (no repair on valid JSON)", got)
	}
	// Guard the test helper itself: fmt import used for future cases.
	_ = fmt.Sprint()
}
