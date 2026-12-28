package review

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Model tiers. The tier decides chunk sizes, verification strictness
// and severity caps — see docs/REVIEW.md for the honest depth table.
const (
	ModelTierSmall    = "small"    // 7B–8B local: medium review level
	ModelTierMid      = "mid"      // 14B–32B local: good
	ModelTierFrontier = "frontier" // BYOK cloud: deep
	ModelTierRouted   = "routed"   // local fast pass + frontier on high-risk files
)

// ProviderConfig is one model endpoint. API selects the wire
// protocol: "openai" (OpenAI-compatible /chat/completions) or
// "ollama" (native /api/chat, the only Ollama surface that
// honours per-request options such as num_ctx). Empty = auto:
// a loopback :11434 base URL is treated as Ollama, everything
// else as OpenAI-compatible.
type ProviderConfig struct {
	BaseURL string `yaml:"base_url"`
	Model   string `yaml:"model"`
	API     string `yaml:"api"` // auto | openai | ollama
	// NumCtx is the context window requested from Ollama's
	// native API (options.num_ctx). Ollama's /v1 compatibility
	// endpoint ignores num_ctx and silently truncates prompts
	// to its server default (often 4096) — kit Tests 2/7,
	// 5 Dec 2026. 0 = tier default (small 8192, mid 16384).
	NumCtx    int    `yaml:"num_ctx"`
	APIKeyEnv string `yaml:"api_key_env"` // env var holding the key (default LOCALCI_REVIEW_API_KEY)
	// EmbeddingsModel, when set, enables semantic retrieval: repo
	// snippets are embedded via the same endpoint's /embeddings API
	// and retrieval blends vector similarity with lexical BM25.
	// Empty (default) = lexical-only retrieval.
	EmbeddingsModel string `yaml:"embeddings_model"`

	// apiKeyValue holds a key supplied directly via environment
	// (LOCALCI_REVIEW_FRONTIER_API_KEY). Never read from YAML:
	// config files stay committable.
	apiKeyValue string
	// apiKeyEnvOperator names a custom key env var chosen by the
	// operator (serve config, or LOCALCI_REVIEW_API_KEY_ENV /
	// LOCALCI_REVIEW_FRONTIER_API_KEY_ENV). It is never set from
	// repo-committed YAML: a repo config may only name the two
	// allowlisted LOCALCI_REVIEW_*_API_KEY variables, so it can
	// never redirect an unrelated secret (OPENAI_API_KEY,
	// LOCALCI_WEBHOOK_SECRET, a CI token, ...) to its base_url.
	apiKeyEnvOperator string
	// baseURLOperator records that BaseURL was chosen by the
	// operator (LOCALCI_REVIEW_*_BASE_URL env or the serve
	// service's own config), not by a repo-committed file.
	// APIKey refuses to send a key to a non-loopback base_url
	// that only repo config chose: cloning a hostile repo and
	// running `localci review` must not exfiltrate
	// LOCALCI_REVIEW_API_KEY to the repo's endpoint.
	baseURLOperator bool
}

// WithOperatorBaseURL marks BaseURL as operator-chosen (serve
// config), allowing the API key to be sent to it.
func (p ProviderConfig) WithOperatorBaseURL() ProviderConfig {
	p.baseURLOperator = true
	return p
}

// WithOperatorAPIKeyEnv returns a copy whose key env var was
// chosen by the operator (e.g. the serve service's own config),
// not by a repo-committed file. Only operator-controlled config
// may name a custom variable; repo config is allowlist-only.
func (p ProviderConfig) WithOperatorAPIKeyEnv(name string) ProviderConfig {
	p.apiKeyEnvOperator = name
	return p
}

var apiKeyEnvNameRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

// allowedRepoAPIKeyEnvs is the complete allowlist of env vars a
// repo-committed config may name as the model API key. A denylist
// cannot work here: any other name in the process environment
// (OPENAI_API_KEY, LOCALCI_WEBHOOK_SECRET, AWS_*, CI tokens, ...)
// would be sent to whatever base_url the same config specifies.
// Custom names are an operator decision only (serve config or
// LOCALCI_REVIEW_API_KEY_ENV), never a repo decision.
var allowedRepoAPIKeyEnvs = map[string]bool{
	"LOCALCI_REVIEW_API_KEY":          true,
	"LOCALCI_REVIEW_FRONTIER_API_KEY": true,
}

const defaultAPIKeyEnv = "LOCALCI_REVIEW_API_KEY"

// sanitizeAPIKeyEnv validates a repo-config api_key_env name
// against the allowlist. Anything else falls back to
// LOCALCI_REVIEW_API_KEY; the second return value is a human
// warning ("" when the name was fine).
func sanitizeAPIKeyEnv(name string) (string, string) {
	if name == "" {
		return defaultAPIKeyEnv, ""
	}
	if !allowedRepoAPIKeyEnvs[name] {
		return defaultAPIKeyEnv, fmt.Sprintf(
			"api_key_env %q is not allowed from repo config (only LOCALCI_REVIEW_API_KEY and LOCALCI_REVIEW_FRONTIER_API_KEY may be named; a custom variable must be chosen by the operator via LOCALCI_REVIEW_API_KEY_ENV or the serve config); using %s",
			name, defaultAPIKeyEnv)
	}
	return name, ""
}

// APIKey resolves the provider's key from the environment. Keys are
// never read from the config file itself, so configs stay committable.
// A repo/hand-built config can only ever resolve an allowlisted
// variable; a custom name is honoured only when the operator set
// it through WithOperatorAPIKeyEnv / LOCALCI_REVIEW_API_KEY_ENV.
func (p ProviderConfig) APIKey() string {
	if !p.baseURLOperator && p.BaseURL != "" && !isLoopbackURL(p.BaseURL) {
		// Repo-config-chosen remote endpoint: never send the
		// operator's key there. The operator opts in by setting
		// LOCALCI_REVIEW_BASE_URL (or the serve config), which
		// marks the URL operator-chosen. Loopback endpoints
		// (local Ollama) are unaffected.
		return ""
	}
	if p.apiKeyValue != "" {
		return p.apiKeyValue
	}
	if p.apiKeyEnvOperator != "" && apiKeyEnvNameRe.MatchString(p.apiKeyEnvOperator) {
		return os.Getenv(p.apiKeyEnvOperator)
	}
	env, _ := sanitizeAPIKeyEnv(p.APIKeyEnv)
	return os.Getenv(env)
}

// ValidateProviderConfig checks a hand-built provider config
// (e.g. from the serve service's operator config) against the
// same URL policy repo configs face: https except loopback, no
// userinfo/query/fragment. The SSRF-safe HTTP client applies on
// top at request time.
func ValidateProviderConfig(pc ProviderConfig) error {
	if strings.TrimSpace(pc.Model) == "" {
		return fmt.Errorf("provider model is empty")
	}
	if pc.apiKeyEnvOperator != "" && !apiKeyEnvNameRe.MatchString(pc.apiKeyEnvOperator) {
		return fmt.Errorf("api_key_env %q is not a valid environment variable name", pc.apiKeyEnvOperator)
	}
	return validateProviderURL(pc.BaseURL)
}

// ValidateAPIBase checks a platform API base URL (https, http
// only for loopback).
func ValidateAPIBase(raw string) error { return validateAPIBase(raw) }

// PathInstruction is a per-path review instruction from config.
type PathInstruction struct {
	Path string `yaml:"path"` // glob, e.g. "api/**"
	Text string `yaml:"text"`
}

// ContextConfig controls repo-wide review context (Phase 2): the
// local repo index, per-chunk retrieval, and the prompt budget for
// retrieved snippets.
type ContextConfig struct {
	Enabled     bool `yaml:"enabled"`      // default true
	MaxSnippets int  `yaml:"max_snippets"` // similar-code snippets per chunk (default 5)
	TokenBudget int  `yaml:"token_budget"` // approx. token budget for context per chunk (default 2000)
}

// ChecksConfig controls pre-merge checks (Phase 3). Pointer
// booleans distinguish "unset" (use the default) from an explicit
// false in YAML.
type ChecksConfig struct {
	// TitleRegex, when set, requires the PR/MR title to match.
	TitleRegex string `yaml:"title_regex"`
	// RequireDescription defaults to true in PR mode.
	RequireDescription *bool `yaml:"require_description"`
	// ChangelogPath defaults to CHANGELOG.md; the check is
	// skipped when the file does not exist in the repo.
	ChangelogPath string `yaml:"changelog_path"`
	// NoTODO defaults to true: no TODO/FIXME added in the diff.
	NoTODO *bool `yaml:"no_todo"`
	// TestCoverage defaults to true: changed exported symbols
	// should have associated test changes.
	TestCoverage *bool `yaml:"test_coverage"`
	// BinaryFiles defaults to true: warn on added binary files.
	BinaryFiles *bool `yaml:"binary_files"`
	// Required lists check names whose failure requests changes.
	// Default: title, description, changelog, todo.
	Required []string `yaml:"required"`
}

// Check names (stable identifiers used in `required` lists).
const (
	CheckTitle       = "title"
	CheckDescription = "description"
	CheckChangelog   = "changelog"
	CheckTODO        = "todo"
	CheckTests       = "tests"
	CheckBinary      = "binary"
)

// Config is .localci/review.yaml.
type Config struct {
	Provider      ProviderConfig    `yaml:"provider"`
	Frontier      *ProviderConfig   `yaml:"frontier"`
	Tier          string            `yaml:"tier"`
	FailOn        string            `yaml:"fail_on"`
	MinConfidence float64           `yaml:"min_confidence"`
	Include       []string          `yaml:"include"`
	Exclude       []string          `yaml:"exclude"`
	Instructions  []PathInstruction `yaml:"instructions"`
	NoModel       bool              `yaml:"no_model"`
	Context       ContextConfig     `yaml:"context"`
	Checks        ChecksConfig      `yaml:"checks"`
	// ApproveWhenClean allows an APPROVE review state when there
	// are zero findings and all checks pass. Default false —
	// LocalCI never auto-approves unless explicitly opted in.
	ApproveWhenClean bool `yaml:"approve_when_clean"`
	// RequestChangesOn: critical (default) | warning | never.
	RequestChangesOn string `yaml:"request_changes_on"`
	// VerifyFixes runs fix verification automatically in PR mode.
	VerifyFixes bool `yaml:"verify_fixes"`

	// Warnings collects non-fatal config problems (e.g. a refused
	// api_key_env) for the CLI to surface. Not a YAML field.
	Warnings []string `yaml:"-"`
}

// DefaultConfig returns the zero-config defaults: local Ollama.
func DefaultConfig() Config {
	return Config{
		Provider: ProviderConfig{
			BaseURL: "http://localhost:11434/v1",
			Model:   "qwen2.5-coder",
		},
		// The default model is qwen2.5-coder (7B class), so the
		// default tier is small; parseConfig raises it to mid
		// when a different model is configured without a tier.
		Tier:          ModelTierSmall,
		FailOn:        "warning",
		MinConfidence: 0.5,
		Checks: ChecksConfig{
			ChangelogPath: "CHANGELOG.md",
			Required:      []string{CheckTitle, CheckDescription, CheckChangelog, CheckTODO},
		},
		RequestChangesOn: "critical",
		Context: ContextConfig{
			Enabled:     true,
			MaxSnippets: 5,
			TokenBudget: 2000,
		},
	}
}

const maxConfigBytes = 256 * 1024

// LoadConfig reads <dir>/.localci/review.yaml when present, then
// applies LOCALCI_REVIEW_* environment overrides. Local mode only:
// in PR mode use LoadConfigPR, which never trusts the PR head's
// config (a hostile PR could otherwise redirect model traffic,
// name a CI token as the API key, or disable the review gate).
func LoadConfig(dir string) (Config, error) {
	path := filepath.Join(dir, ".localci", "review.yaml")
	data, err := readBoundedFile(path, maxConfigBytes, false)
	switch {
	case err == nil:
		return parseConfig(data, path)
	case os.IsNotExist(err):
		return parseConfig(nil, path)
	default:
		return DefaultConfig(), fmt.Errorf("reading %s: %w", path, err)
	}
}

// PRBaseRef resolves the PR/MR base ref for trusted-config
// loading and diffing: an explicit --base wins, then the GitLab
// diff-base SHA, then origin/<GITHUB_BASE_REF>.
func PRBaseRef(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if b := os.Getenv("CI_MERGE_REQUEST_DIFF_BASE_SHA"); b != "" {
		return b
	}
	if b := os.Getenv("GITHUB_BASE_REF"); b != "" {
		return "origin/" + b
	}
	return ""
}

// LoadConfigPR loads configuration for PR mode from the base ref
// (`git show <base>:.localci/review.yaml`), never from the PR head
// checkout. When the base ref or base config is unavailable the
// defaults plus environment overrides are used. Returned notes
// are surfaced in the walkthrough/terminal report.
func LoadConfigPR(dir, baseRef string) (Config, []string, error) {
	var notes []string
	var data []byte
	source := "defaults (no base config)"
	if baseRef != "" && refReachable(dir, baseRef) {
		if content, ok := gitShowFile(dir, baseRef, ".localci/review.yaml"); ok {
			if len(content) > maxConfigBytes {
				return DefaultConfig(), notes, fmt.Errorf("base config .localci/review.yaml exceeds %d bytes", maxConfigBytes)
			}
			data = []byte(content)
			source = baseRef + ":.localci/review.yaml"
		}
	} else if baseRef != "" {
		notes = append(notes, fmt.Sprintf(
			"PR base ref %q is not reachable in this checkout; review gate configuration falls back to defaults (PR-head config is never trusted).",
			baseRef))
	} else {
		notes = append(notes,
			"No PR base ref is known; review gate configuration falls back to defaults (PR-head config is never trusted).")
	}
	if PRGateConfigChanged(dir, baseRef) {
		notes = append(notes,
			"This PR changes .localci/review.yaml and/or .localci/learnings.yaml. Gate-configuration changes in the PR were ignored for this review (base-branch configuration applies) and take effect only after merge.")
	}
	cfg, err := parseConfig(data, source)
	return cfg, notes, err
}

// PRGateConfigChanged reports whether the PR head's gate-config
// files differ from the base ref's (added, removed, or modified).
func PRGateConfigChanged(dir, baseRef string) bool {
	for _, path := range []string{".localci/review.yaml", ".localci/learnings.yaml"} {
		head, headErr := readBoundedFile(filepath.Join(dir, filepath.FromSlash(path)), maxConfigBytes, false)
		headExists := headErr == nil
		base, baseExists := gitShowFile(dir, baseRef, path)
		if headExists != baseExists {
			return true
		}
		if headExists && string(head) != base {
			return true
		}
	}
	return false
}

// parseConfig decodes config YAML (nil = defaults only) with
// strict field checking, applies environment overrides (env wins
// over file), and validates every security-relevant field.
func parseConfig(data []byte, source string) (Config, error) {
	cfg := DefaultConfig()
	minConfSet := false
	tierSet := false
	if len(bytes.TrimSpace(data)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && err != io.EOF {
			return cfg, fmt.Errorf("parsing %s: %w", source, err)
		}
		var raw map[string]any
		if err := yaml.Unmarshal(data, &raw); err == nil {
			_, minConfSet = raw["min_confidence"]
			_, tierSet = raw["tier"]
		}
	}
	// Environment overrides: CI/operator-controlled, so they win
	// over any file (base or local).
	if v := os.Getenv("LOCALCI_REVIEW_BASE_URL"); v != "" {
		cfg.Provider.BaseURL = v
		cfg.Provider.baseURLOperator = true
	}
	if v := os.Getenv("LOCALCI_REVIEW_MODEL"); v != "" {
		cfg.Provider.Model = v
	}
	if v := os.Getenv("LOCALCI_REVIEW_TIER"); v != "" {
		cfg.Tier = v
		tierSet = true
	}
	if v := os.Getenv("LOCALCI_REVIEW_API"); v != "" {
		cfg.Provider.API = v
	}
	if v := os.Getenv("LOCALCI_REVIEW_NUM_CTX"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return cfg, fmt.Errorf("LOCALCI_REVIEW_NUM_CTX %q is not a non-negative integer", v)
		}
		cfg.Provider.NumCtx = n
	}
	if v := os.Getenv("LOCALCI_REVIEW_EMBEDDINGS_MODEL"); v != "" {
		cfg.Provider.EmbeddingsModel = v
	}
	// Frontier env overrides (env wins over file). A frontier
	// endpoint can be introduced by env alone when a base URL is
	// given.
	if v := os.Getenv("LOCALCI_REVIEW_FRONTIER_BASE_URL"); v != "" {
		if cfg.Frontier == nil {
			cfg.Frontier = &ProviderConfig{}
		}
		cfg.Frontier.BaseURL = v
		cfg.Frontier.baseURLOperator = true
	}
	if cfg.Frontier != nil {
		if v := os.Getenv("LOCALCI_REVIEW_FRONTIER_MODEL"); v != "" {
			cfg.Frontier.Model = v
		}
		if v := os.Getenv("LOCALCI_REVIEW_FRONTIER_API_KEY"); v != "" {
			cfg.Frontier.apiKeyValue = v
		}
	}
	// Operator-chosen custom key variables (env is operator
	// controlled, so these may name any variable, e.g.
	// OPENAI_API_KEY; repo YAML may not — see sanitizeAPIKeyEnv).
	if v := os.Getenv("LOCALCI_REVIEW_API_KEY_ENV"); v != "" {
		if !apiKeyEnvNameRe.MatchString(v) {
			return cfg, fmt.Errorf("LOCALCI_REVIEW_API_KEY_ENV %q is not a valid environment variable name", v)
		}
		cfg.Provider.apiKeyEnvOperator = v
	}
	if v := os.Getenv("LOCALCI_REVIEW_FRONTIER_API_KEY_ENV"); v != "" {
		if !apiKeyEnvNameRe.MatchString(v) {
			return cfg, fmt.Errorf("LOCALCI_REVIEW_FRONTIER_API_KEY_ENV %q is not a valid environment variable name", v)
		}
		if cfg.Frontier != nil {
			cfg.Frontier.apiKeyEnvOperator = v
		}
	}
	if cfg.Provider.BaseURL == "" {
		cfg.Provider.BaseURL = "http://localhost:11434/v1"
	}
	if cfg.Provider.Model == "" {
		cfg.Provider.Model = "qwen2.5-coder"
	}
	// api_key_env allowlist (all modes).
	if _, warn := sanitizeAPIKeyEnv(cfg.Provider.APIKeyEnv); warn != "" {
		cfg.Warnings = append(cfg.Warnings, "provider: "+warn)
	}
	if cfg.Frontier != nil {
		if _, warn := sanitizeAPIKeyEnv(cfg.Frontier.APIKeyEnv); warn != "" {
			cfg.Warnings = append(cfg.Warnings, "frontier: "+warn)
		}
		if cfg.Frontier.BaseURL == "" {
			return cfg, fmt.Errorf("frontier.base_url is required when a frontier provider is configured")
		}
		if cfg.Frontier.Model == "" {
			cfg.Frontier.Model = cfg.Provider.Model
		}
	}
	for _, pc := range []struct {
		name string
		p    *ProviderConfig
	}{{"provider", &cfg.Provider}, {"frontier", cfg.Frontier}} {
		if pc.p != nil && !pc.p.baseURLOperator && pc.p.BaseURL != "" && !isLoopbackURL(pc.p.BaseURL) &&
			(os.Getenv(defaultAPIKeyEnv) != "" || os.Getenv("LOCALCI_REVIEW_FRONTIER_API_KEY") != "" || pc.p.apiKeyEnvOperator != "") {
			cfg.Warnings = append(cfg.Warnings, pc.name+": base_url is a non-loopback endpoint chosen by repo config; the API key will NOT be sent to it (set LOCALCI_REVIEW_BASE_URL / LOCALCI_REVIEW_FRONTIER_BASE_URL as the operator to allow it)")
		}
	}
	// base_url validation (all modes).
	if err := validateProviderURL(cfg.Provider.BaseURL); err != nil {
		return cfg, fmt.Errorf("provider: %w", err)
	}
	if cfg.Frontier != nil {
		if err := validateProviderURL(cfg.Frontier.BaseURL); err != nil {
			return cfg, fmt.Errorf("frontier: %w", err)
		}
	}
	switch cfg.Tier {
	case ModelTierSmall, ModelTierMid, ModelTierFrontier, ModelTierRouted, "":
		if cfg.Tier == "" {
			tierSet = false
		}
	default:
		return cfg, fmt.Errorf("unknown tier %q (want small, mid, frontier or routed)", cfg.Tier)
	}
	if !tierSet {
		// Tier unset: the default qwen2.5-coder (untagged or
		// :7b/:8b) is a small model; anything else defaults mid.
		if isDefaultQwenModel(cfg.Provider.Model) {
			cfg.Tier = ModelTierSmall
		} else {
			cfg.Tier = ModelTierMid
		}
	}
	if cfg.Tier == ModelTierRouted && cfg.Frontier == nil {
		return cfg, fmt.Errorf("tier \"routed\" requires a frontier provider (set frontier.base_url/model or LOCALCI_REVIEW_FRONTIER_BASE_URL)")
	}
	// Provider API selection + Ollama context window. num_ctx
	// defaults by tier: small models get 8192 (enough for a
	// chunk + context + JSON output without silent prompt
	// truncation at Ollama's 4096 server default).
	for _, pc := range []*ProviderConfig{&cfg.Provider, cfg.Frontier} {
		if pc == nil {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(pc.API)) {
		case "", "auto", "openai", "ollama":
			pc.API = strings.ToLower(strings.TrimSpace(pc.API))
		default:
			return cfg, fmt.Errorf("provider api %q is unknown (want auto, openai or ollama)", pc.API)
		}
		if pc.NumCtx < 0 || pc.NumCtx > 262144 {
			return cfg, fmt.Errorf("provider num_ctx %d is out of range (0 = tier default, max 262144)", pc.NumCtx)
		}
	}
	if cfg.Provider.NumCtx == 0 {
		cfg.Provider.NumCtx = defaultNumCtx(cfg.Tier)
	}
	if cfg.FailOn == "" {
		cfg.FailOn = "warning"
	}
	if cfg.FailOn != "never" {
		if _, err := ParseSeverity(cfg.FailOn); err != nil {
			return cfg, fmt.Errorf("fail_on: %w", err)
		}
	}
	if minConfSet {
		if math.IsNaN(cfg.MinConfidence) || math.IsInf(cfg.MinConfidence, 0) {
			return cfg, fmt.Errorf("min_confidence must be a finite number in [0,1]")
		}
		if cfg.MinConfidence < 0 {
			cfg.MinConfidence = 0
		}
		if cfg.MinConfidence > 1 {
			cfg.MinConfidence = 1
		}
	} else if cfg.MinConfidence == 0 {
		cfg.MinConfidence = 0.5
	}
	if cfg.Context.MaxSnippets <= 0 {
		cfg.Context.MaxSnippets = 5
	}
	if cfg.Context.TokenBudget <= 0 {
		cfg.Context.TokenBudget = 2000
	}
	switch cfg.RequestChangesOn {
	case "", "critical", "warning", "never":
		if cfg.RequestChangesOn == "" {
			cfg.RequestChangesOn = "critical"
		}
	default:
		return cfg, fmt.Errorf("request_changes_on: unknown value %q (want critical, warning or never)", cfg.RequestChangesOn)
	}
	if cfg.Checks.TitleRegex != "" {
		if _, err := regexp.Compile(cfg.Checks.TitleRegex); err != nil {
			return cfg, fmt.Errorf("checks.title_regex: %w", err)
		}
	}
	if cfg.Checks.ChangelogPath == "" {
		cfg.Checks.ChangelogPath = "CHANGELOG.md"
	}
	if len(cfg.Checks.Required) == 0 {
		cfg.Checks.Required = []string{CheckTitle, CheckDescription, CheckChangelog, CheckTODO}
	}
	return cfg, nil
}

// defaultNumCtx is the Ollama context window requested when the
// config does not set num_ctx: sized so a chunk + retrieved
// context + JSON output fits without Ollama silently truncating
// the prompt to its server default.
func defaultNumCtx(tier string) int {
	if tier == ModelTierMid {
		return 16384
	}
	return 8192
}

// ContextBudget returns the per-chunk context token budget for the
// configured tier. Small models get a tighter budget (half), per
// the small-model rules.
func (c Config) ContextBudget() int {
	budget := c.Context.TokenBudget
	if budget <= 0 {
		budget = 2000
	}
	if c.Tier == ModelTierSmall {
		budget /= 2
	}
	if budget < 200 {
		budget = 200
	}
	return budget
}

// FailThreshold returns the severity at/above which review exits 1,
// or "" for never.
func (c Config) FailThreshold() Severity {
	if c.FailOn == "never" {
		return ""
	}
	s, _ := ParseSeverity(c.FailOn)
	return s
}

// InstructionsFor returns the custom instructions matching a path.
func (c Config) InstructionsFor(path string) []string {
	var out []string
	for _, ins := range c.Instructions {
		if MatchGlob(ins.Path, path) {
			out = append(out, ins.Text)
		}
	}
	return out
}

// isDefaultQwenModel reports whether model is the default
// qwen2.5-coder (untagged, :7b or :8b).
func isDefaultQwenModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	switch m {
	case "qwen2.5-coder", "qwen2.5-coder:7b", "qwen2.5-coder:8b",
		"qwen2.5-coder:latest":
		return true
	}
	return false
}

// MatchGlob matches a path against a glob with real ** semantics:
//
//   - A pattern with no slash (e.g. "*.go") matches the base name
//     at any depth.
//   - A pattern with slashes matches segment by segment: "*"
//     matches within one segment, and a "**" segment matches zero
//     or more whole segments. So "src/**/x.go" matches
//     "src/x.go", "src/a/x.go" and "src/a/b/x.go", while
//     "src/*.go" matches only "src/x.go". A trailing "/**"
//     matches the directory itself and everything under it.
func MatchGlob(pattern, path string) bool {
	if pattern == "" || path == "" {
		return false
	}
	pattern = filepath.ToSlash(pattern)
	path = filepath.ToSlash(path)
	if !strings.Contains(pattern, "/") {
		ok, _ := pathpkg.Match(pattern, pathpkg.Base(path))
		return ok
	}
	patSegs := strings.Split(pattern, "/")
	pathSegs := strings.Split(path, "/")
	return matchSegments(patSegs, pathSegs)
}

// matchSegments is segment-wise glob matching with ** support
// (dynamic programming over segment indices).
func matchSegments(pat, path []string) bool {
	// dp[i][j]: pat[i:] matches path[j:].
	dp := make([][]bool, len(pat)+1)
	for i := range dp {
		dp[i] = make([]bool, len(path)+1)
	}
	dp[len(pat)][len(path)] = true
	for i := len(pat); i >= 0; i-- {
		for j := len(path); j >= 0; j-- {
			if i == len(pat) {
				dp[i][j] = j == len(path)
				continue
			}
			if pat[i] == "**" {
				// Zero segments, or consume one and stay.
				dp[i][j] = dp[i+1][j] || (j < len(path) && dp[i][j+1])
				continue
			}
			if j >= len(path) {
				dp[i][j] = false
				continue
			}
			ok, _ := pathpkg.Match(pat[i], path[j]) // path.Match: backslash escapes metachars on every OS
			dp[i][j] = ok && dp[i+1][j+1]
		}
	}
	return dp[0][0]
}

// Included applies include/exclude config to a path.
func (c Config) Included(path string) bool {
	for _, ex := range c.Exclude {
		if MatchGlob(ex, path) {
			return false
		}
	}
	if len(c.Include) == 0 {
		return true
	}
	for _, in := range c.Include {
		if MatchGlob(in, path) {
			return true
		}
	}
	return false
}
