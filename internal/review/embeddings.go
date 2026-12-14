package review

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// Embedder computes embedding vectors for texts. The HTTP
// implementation speaks the OpenAI-compatible /embeddings shape
// (OpenAI, Ollama, vLLM, LM Studio, ...). Embeddings are optional:
// without an embeddings model, retrieval is lexical (BM25) only.
type Embedder interface {
	Embed(ctx context.Context, texts []string) ([][]float64, error)
}

// HTTPEmbedder is an OpenAI-compatible embeddings client.
type HTTPEmbedder struct {
	BaseURL string
	Model   string
	APIKey  string
	Client  *http.Client

	redactOverride *bool
}

// NewHTTPEmbedder builds an embedder from provider config, or nil
// when no embeddings model is configured.
func NewHTTPEmbedder(pc ProviderConfig) *HTTPEmbedder {
	if pc.EmbeddingsModel == "" {
		return nil
	}
	return &HTTPEmbedder{
		BaseURL: strings.TrimSuffix(pc.BaseURL, "/"),
		Model:   pc.EmbeddingsModel,
		APIKey:  pc.APIKey(),
		Client:  newSecureClient(120 * time.Second),
	}
}

func (e *HTTPEmbedder) redactPrompts() bool {
	if e.redactOverride != nil {
		return *e.redactOverride
	}
	return !isLoopbackURL(e.BaseURL)
}

type embeddingsRequest struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

type embeddingsResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float64 `json:"embedding"`
	} `json:"data"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Embed returns one vector per input text, in input order.
// Texts are secret-redacted before sending to a non-loopback
// endpoint, same as review prompts.
func (e *HTTPEmbedder) Embed(ctx context.Context, texts []string) ([][]float64, error) {
	if e.redactPrompts() {
		redacted := make([]string, len(texts))
		for i, t := range texts {
			redacted[i] = RedactSecrets(t)
		}
		texts = redacted
	}
	data, err := json.Marshal(embeddingsRequest{Model: e.Model, Input: texts})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		e.BaseURL+"/embeddings", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if e.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+e.APIKey)
	}
	client := e.Client
	if client == nil {
		client = newSecureClient(120 * time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("embeddings request to %s: %w", e.BaseURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("embeddings request failed: HTTP %d: %s", resp.StatusCode, truncate(string(body), 300))
	}
	var er embeddingsResponse
	if err := json.Unmarshal(body, &er); err != nil {
		return nil, fmt.Errorf("parsing embeddings response: %w", err)
	}
	if er.Error != nil {
		return nil, fmt.Errorf("embeddings error: %s", er.Error.Message)
	}
	out := make([][]float64, len(texts))
	for _, d := range er.Data {
		if d.Index >= 0 && d.Index < len(out) {
			out[d.Index] = d.Embedding
		}
	}
	for i, v := range out {
		if v == nil {
			return nil, fmt.Errorf("embeddings response missing vector %d", i)
		}
	}
	return out, nil
}

// cosine returns the cosine similarity of two vectors (0 when
// either is empty or zero).
func cosine(a, b []float64) float64 {
	if len(a) == 0 || len(b) == 0 || len(a) != len(b) {
		return 0
	}
	var dot, na, nb float64
	for i := range a {
		dot += a[i] * b[i]
		na += a[i] * a[i]
		nb += b[i] * b[i]
	}
	if na == 0 || nb == 0 {
		return 0
	}
	return dot / (math.Sqrt(na) * math.Sqrt(nb))
}
