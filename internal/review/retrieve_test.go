package review

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var retrieveFiles = map[string]string{
	"store.go": `package store

func Save(id string, data []byte) error {
	return writeRecord(id, data)
}

func writeRecord(id string, data []byte) error { return nil }
`,
	"main.go": `package main

import "example.com/x/store"

func main() {
	_ = store.Save("a", nil)
}
`,
	"store_test.go": `package store

import "testing"

func TestSave(t *testing.T) {
	if err := Save("x", nil); err != nil {
		t.Fatal(err)
	}
}
`,
	"weather.go": `package weather

func Forecast(city string) string {
	return "sunny skies over " + city
}
`,
}

func TestRetrieveContextCallersTestsDefinitions(t *testing.T) {
	cfg := DefaultConfig()
	ix := BuildIndexFromContents(retrieveFiles, cfg)
	fd := FileDiff{Path: "store.go", Content: retrieveFiles["store.go"],
		AddedLines: []AddedLine{{Line: 4, Text: "\treturn writeRecord(id, data)"}}}
	chunks := ChunkFile(fd, cfg.Tier)
	if len(chunks) != 1 {
		t.Fatalf("want 1 chunk, got %d", len(chunks))
	}
	block := RetrieveContext(context.Background(), ix, fd, chunks[0], cfg, nil, []string{"abc1234 initial store"})
	if block.Snippets == 0 {
		t.Fatal("no snippets retrieved")
	}
	files := map[string]bool{}
	for _, f := range block.Files {
		files[f] = true
	}
	if !files["main.go"] {
		t.Fatalf("caller main.go missing from context: %v\n%s", block.Files, block.Text)
	}
	if !files["store_test.go"] {
		t.Fatalf("test file missing from context: %v", block.Files)
	}
	if !strings.Contains(block.Text, "calls Save") {
		t.Fatalf("caller section mislabelled:\n%s", block.Text)
	}
	if !strings.Contains(block.Text, "definition of writeRecord") {
		t.Fatalf("definition of writeRecord missing:\n%s", block.Text)
	}
	if !strings.Contains(block.Text, "abc1234 initial store") {
		t.Fatalf("history missing:\n%s", block.Text)
	}
	if !strings.Contains(block.Text, "Repository context") {
		t.Fatal("context header missing")
	}
}

func TestRetrieveContextBudget(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Context.TokenBudget = 300
	ix := BuildIndexFromContents(retrieveFiles, cfg)
	fd := FileDiff{Path: "store.go", Content: retrieveFiles["store.go"],
		AddedLines: []AddedLine{{Line: 4, Text: "\treturn writeRecord(id, data)"}}}
	chunks := ChunkFile(fd, cfg.Tier)
	block := RetrieveContext(context.Background(), ix, fd, chunks[0], cfg, nil, nil)
	if got := estimateTokens(block.Text); got > cfg.Context.TokenBudget+60 {
		t.Fatalf("context over budget: %d tokens (budget %d)\n%s", got, cfg.Context.TokenBudget, block.Text)
	}
	// Disabled context returns nothing.
	cfg.Context.Enabled = false
	if b := RetrieveContext(context.Background(), ix, fd, chunks[0], cfg, nil, nil); b.Text != "" {
		t.Fatal("disabled context must be empty")
	}
}

func TestBM25RankingSanity(t *testing.T) {
	cfg := DefaultConfig()
	ix := BuildIndexFromContents(map[string]string{
		"config.go":  "package cfg\n\nfunc ParseConfigFile(path string) error {\n\treturn readConfig(path)\n}\n",
		"weather.go": "package weather\n\nfunc Forecast(city string) string {\n\treturn \"sunny skies\"\n}\n",
	}, cfg)
	query := termFreq("parse the config file and validate settings")
	ranked := ix.rankSimilar(query, nil, 2, nil)
	if len(ranked) == 0 || ranked[0].doc.File != "config.go" {
		t.Fatalf("config should rank first: %+v", ranked)
	}
}

// fakeEmbedServer returns deterministic vectors keyed on content:
// storage-ish texts -> [1,0], weather-ish -> [0,1], else [0.5,0.5].
func fakeEmbedServer(t *testing.T, calls *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/embeddings") {
			w.WriteHeader(404)
			return
		}
		*calls++
		var req embeddingsRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		type item struct {
			Index     int       `json:"index"`
			Embedding []float64 `json:"embedding"`
		}
		var data []item
		for i, text := range req.Input {
			lower := strings.ToLower(text)
			vec := []float64{0.5, 0.5}
			switch {
			case strings.Contains(lower, "postgres") || strings.Contains(lower, "storage") || strings.Contains(lower, "database"):
				vec = []float64{1, 0}
			case strings.Contains(lower, "sunny") || strings.Contains(lower, "forecast"):
				vec = []float64{0, 1}
			}
			data = append(data, item{Index: i, Embedding: vec})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
}

func TestEmbeddingsBlendRetrieval(t *testing.T) {
	calls := 0
	srv := fakeEmbedServer(t, &calls)
	defer srv.Close()
	emb := &HTTPEmbedder{BaseURL: srv.URL, Model: "fake-embed", Client: srv.Client()}

	dir := t.TempDir()
	files := map[string]string{
		"db.go":      "package db\n\nfunc ConnectDB() {\n\topen postgres connection pool\n}\n",
		"weather.go": "package weather\n\nfunc Forecast() string {\n\treturn \"sunny skies\"\n}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := DefaultConfig()
	cfg.Provider.EmbeddingsModel = "fake-embed"
	ix, stats, err := BuildOrRefreshIndex(context.Background(), dir, cfg, emb)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Embeddings == 0 {
		t.Fatalf("no embeddings stored: %+v", stats)
	}
	if _, err := os.Stat(filepath.Join(dir, ".localci", "index", "embeddings.json")); err != nil {
		t.Fatalf("embeddings.json missing: %v", err)
	}

	// Query with weak lexical overlap ("storage" appears in neither
	// doc) but a strong embedding match to the database doc.
	query := "init the storage layer at startup"
	vecs, err := emb.Embed(context.Background(), []string{query})
	if err != nil {
		t.Fatal(err)
	}
	ranked := ix.rankSimilar(termFreq(query), vecs[0], 2, nil)
	if len(ranked) == 0 || ranked[0].doc.File != "db.go" {
		t.Fatalf("embedding blend should rank db.go first: %+v", ranked)
	}
	// Lexical-only cannot rank it (no shared terms).
	if lex := ix.rankSimilar(termFreq(query), nil, 2, nil); len(lex) != 0 {
		t.Fatalf("lexical-only should find nothing here: %+v", lex)
	}

	// Second refresh with no changes: no new embedding calls.
	before := calls
	if _, _, err := BuildOrRefreshIndex(context.Background(), dir, cfg, emb); err != nil {
		t.Fatal(err)
	}
	if calls != before {
		t.Fatalf("unchanged refresh re-embedded: %d -> %d calls", before, calls)
	}
}

func TestHTTPProviderSendsContext(t *testing.T) {
	var sawContext bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if strings.Contains(m.Content, "Repository context") &&
				strings.Contains(m.Content, "main.go") {
				sawContext = true
			}
		}
		content := `{"findings":[{"file":"main.go","line":6,"severity":"warning","confidence":0.9,"category":"cross-file","title":"caller breaks","evidence":"_ = store.Save(\"a\", nil)"}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": content}}},
		})
	}))
	defer srv.Close()
	p := &HTTPProvider{BaseURL: srv.URL, Model: "fake", Client: srv.Client()}
	chunk := Chunk{File: "store.go", StartLine: 3, EndLine: 5, Text: "3: func Save() {}\n", AddedLines: []int{3}}
	findings, err := p.Review(context.Background(), ReviewRequest{
		Chunk:        chunk,
		Context:      "Repository context (related code):\n--- main.go (calls Save) ---\n6: _ = store.Save(\"a\", nil)\n",
		ContextFiles: []string{"main.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawContext {
		t.Fatal("context block not sent to the model")
	}
	if len(findings) != 1 || findings[0].File != "main.go" || findings[0].Line != 6 {
		t.Fatalf("context-file citation not parsed: %+v", findings)
	}
}

func TestPipelineContextFindingValidation(t *testing.T) {
	cfg := DefaultConfig()
	ix := BuildIndexFromContents(retrieveFiles, cfg)
	fd := FileDiff{Path: "store.go", Content: retrieveFiles["store.go"],
		AddedLines: []AddedLine{{Line: 4, Text: "\treturn writeRecord(id, data)"}}}
	cs := ChangeSet{Files: []FileDiff{fd}, Tier: TierLite}

	good := Finding{File: "main.go", Line: 6, Severity: SeverityWarning, Confidence: 0.9,
		Category: "cross-file", Title: "caller ignores Save error contract",
		Evidence: `_ = store.Save("a", nil)`}
	hallucinated := Finding{File: "main.go", Line: 6, Severity: SeverityWarning, Confidence: 0.9,
		Category: "logic", Title: "made up", Evidence: "store.DeleteEverything()"}
	unseen := Finding{File: "weather.go", Line: 4, Severity: SeverityWarning, Confidence: 0.9,
		Category: "logic", Title: "cites file never sent as context",
		Evidence: `return "sunny skies over " + city`}

	pipe := &Pipeline{
		Cfg:   cfg,
		Index: ix,
		Provider: fakeProvider{spec: EvalProviderSpec{
			Findings: []Finding{good, hallucinated, unseen},
		}},
	}
	res, err := pipe.Run(context.Background(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if !res.ContextUsed {
		t.Fatal("context should have been used")
	}
	var kept []Finding
	for _, f := range res.Findings {
		if f.Source == "model" {
			kept = append(kept, f)
		}
	}
	if len(kept) != 1 || kept[0].Title != good.Title {
		t.Fatalf("only the evidenced context finding should survive: %+v (discarded=%d)", res.Findings, res.Discarded)
	}
	if !kept[0].ContextOnly {
		t.Fatal("context-file finding must be ContextOnly")
	}
}
