// Package serve implements `localci serve`: the always-on
// review service (Phase 4). It receives GitLab webhooks
// (merge-request and note events), queues review jobs per
// project, runs the same review pipeline as CI mode against a
// maintained working copy, and posts inline comments +
// walkthroughs — with no per-repo CI configuration.
//
// Trust model (carried from the v0.11.1 audit): the service
// reviews untrusted MR code, so review configuration and
// learnings always come from the MR's base ref, provider URLs
// pass the same SSRF policy as repo configs, secrets are
// redacted at every log/render boundary, and webhook payloads
// are authenticated with a shared secret before anything is
// queued. The GitLab token lives only in the process
// environment and is never written to disk, logs, or git
// configuration.
package serve

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Ciago-Technologies/local-ci/internal/review"
	"gopkg.in/yaml.v3"
)

// Provider modes for the service.
const (
	ProviderModeNone    = "none"    // deterministic + context only (default without a provider block)
	ProviderModeService = "service" // operator-configured provider wins over repo config
	ProviderModeRepo    = "repo"    // repo base-ref config provider (CI-mode behaviour)
)

// ProjectConfig is one allowlisted project.
type ProjectConfig struct {
	Path string `yaml:"path"` // group/project (subgroups allowed)
	// CloneURL overrides the derived clone URL. Production
	// leaves this empty (https://<gitlab-host>/<path>.git);
	// tests point it at a local repository.
	CloneURL string `yaml:"clone_url"`
}

// ProviderBlock is the operator's model configuration.
type ProviderBlock struct {
	Mode            string `yaml:"mode"` // none | service | repo
	BaseURL         string `yaml:"base_url"`
	Model           string `yaml:"model"`
	APIKeyEnv       string `yaml:"api_key_env"`
	Tier            string `yaml:"tier"`
	EmbeddingsModel string `yaml:"embeddings_model"`
}

// Config is the serve configuration file.
type Config struct {
	Listen    string `yaml:"listen"`     // default 127.0.0.1:4100
	PublicURL string `yaml:"public_url"` // informational (docs/logs)
	StateDir  string `yaml:"state_dir"`  // default ./localci-state

	// WebhookSecretEnv names the env var holding the GitLab
	// webhook secret token. WebhookSecret is a literal fallback
	// (discouraged; a warning is logged — env/systemd
	// credentials are the intended home).
	WebhookSecretEnv string `yaml:"webhook_secret_env"`
	WebhookSecret    string `yaml:"webhook_secret"`

	GitLab struct {
		APIBase  string `yaml:"api_base"`  // default https://gitlab.com/api/v4
		TokenEnv string `yaml:"token_env"` // default LOCALCI_GITLAB_TOKEN
		WebBase  string `yaml:"web_base"`  // default https://gitlab.com
	} `yaml:"gitlab"`

	GitHub struct {
		Enabled          bool   `yaml:"enabled"`
		APIBase          string `yaml:"api_base"` // default https://api.github.com
		TokenEnv         string `yaml:"token_env"`
		WebhookSecretEnv string `yaml:"webhook_secret_env"`
	} `yaml:"github"`

	Projects    []ProjectConfig `yaml:"projects"`
	Provider    ProviderBlock   `yaml:"provider"`
	Concurrency int             `yaml:"concurrency"` // global job cap (default 2)
	// ReviewTimeout bounds one review job (default 10m).
	ReviewTimeout string `yaml:"review_timeout"`
	// Docstrings allows the @localci docstring command
	// (default true).
	Docstrings *bool `yaml:"docstrings"`
	// VerifyFixes runs fix verification before posting
	// suggestions (needs Docker on the service host).
	VerifyFixes bool `yaml:"verify_fixes"`

	// Resolved at load time (not YAML).
	webhookSecret  string
	gitlabToken    string
	githubSecret   string
	githubToken    string
	reviewTimeout  time.Duration
	projectsByPath map[string]ProjectConfig
	Warnings       []string `yaml:"-"`
}

var projectPathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)+$`)

// LoadConfig reads and validates the serve config at path.
// Secrets come from the environment (named by *_env fields);
// literal secrets in the file produce warnings, never echoes.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading serve config: %w", err)
	}
	if len(data) > 256*1024 {
		return nil, fmt.Errorf("serve config exceeds 256KiB")
	}
	cfg := &Config{}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parsing serve config %s: %w", path, err)
	}
	if err := cfg.resolve(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) resolve() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:4100"
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if c.StateDir == "" {
		c.StateDir = "./localci-state"
	}
	if c.GitLab.APIBase == "" {
		c.GitLab.APIBase = "https://gitlab.com/api/v4"
	}
	if err := review.ValidateAPIBase(c.GitLab.APIBase); err != nil {
		return fmt.Errorf("gitlab.api_base: %w", err)
	}
	c.GitLab.APIBase = strings.TrimSuffix(c.GitLab.APIBase, "/")
	if c.GitLab.WebBase == "" {
		c.GitLab.WebBase = "https://gitlab.com"
	}
	if err := review.ValidateAPIBase(c.GitLab.WebBase); err != nil {
		return fmt.Errorf("gitlab.web_base: %w", err)
	}
	c.GitLab.WebBase = strings.TrimSuffix(c.GitLab.WebBase, "/")
	if c.GitLab.TokenEnv == "" {
		c.GitLab.TokenEnv = "LOCALCI_GITLAB_TOKEN"
	}
	c.gitlabToken = os.Getenv(c.GitLab.TokenEnv)
	if v := os.Getenv("LOCALCI_SERVE_LISTEN"); v != "" {
		c.Listen = v
	}
	if v := os.Getenv("LOCALCI_SERVE_STATE_DIR"); v != "" {
		c.StateDir = v
	}
	if c.WebhookSecretEnv == "" {
		c.WebhookSecretEnv = "LOCALCI_WEBHOOK_SECRET"
	}
	c.webhookSecret = os.Getenv(c.WebhookSecretEnv)
	if c.webhookSecret == "" && c.WebhookSecret != "" {
		c.webhookSecret = c.WebhookSecret
		c.Warnings = append(c.Warnings, "webhook_secret is set literally in the config file; prefer the "+c.WebhookSecretEnv+" environment variable")
	}
	if c.webhookSecret == "" {
		return fmt.Errorf("webhook secret is empty: set %s (or webhook_secret_env) — unauthenticated webhooks are refused", c.WebhookSecretEnv)
	}
	if len(c.webhookSecret) < 16 {
		c.Warnings = append(c.Warnings, "webhook secret is shorter than 16 characters — use a long random secret (e.g. 32+ chars) so it cannot be brute-forced")
	}
	if c.gitlabToken == "" && !c.GitHub.Enabled {
		return fmt.Errorf("GitLab token is empty: set %s", c.GitLab.TokenEnv)
	}
	if len(c.Projects) == 0 {
		return fmt.Errorf("projects allowlist is empty: the service reviews nothing without it")
	}
	c.projectsByPath = map[string]ProjectConfig{}
	for _, p := range c.Projects {
		if !projectPathRe.MatchString(p.Path) || strings.Contains(p.Path, "..") {
			return fmt.Errorf("project path %q is not a valid group/project path", p.Path)
		}
		if _, dup := c.projectsByPath[p.Path]; dup {
			return fmt.Errorf("project %q is listed twice", p.Path)
		}
		if p.CloneURL != "" {
			if err := validateCloneURL(p.CloneURL); err != nil {
				return fmt.Errorf("project %q clone_url: %w", p.Path, err)
			}
		}
		c.projectsByPath[p.Path] = p
	}
	if c.Concurrency < 0 {
		return fmt.Errorf("concurrency must be >= 0")
	}
	if c.Concurrency == 0 {
		c.Concurrency = 2
	}
	c.reviewTimeout = 10 * time.Minute
	if c.ReviewTimeout != "" {
		d, err := time.ParseDuration(c.ReviewTimeout)
		if err != nil || d <= 0 {
			return fmt.Errorf("review_timeout %q is not a positive duration", c.ReviewTimeout)
		}
		c.reviewTimeout = d
	}
	// Provider resolution: an explicit mode wins; otherwise a
	// configured provider block means "service", and no block
	// means deterministic-only ("none") — the service must work
	// without a model.
	mode := strings.ToLower(strings.TrimSpace(c.Provider.Mode))
	switch mode {
	case "":
		if c.Provider.BaseURL != "" || c.Provider.Model != "" {
			mode = ProviderModeService
		} else {
			mode = ProviderModeNone
		}
	case ProviderModeNone, ProviderModeService, ProviderModeRepo:
	default:
		return fmt.Errorf("provider.mode %q is unknown (want none, service or repo)", c.Provider.Mode)
	}
	c.Provider.Mode = mode
	if mode == ProviderModeService {
		pc := c.providerConfig()
		if err := review.ValidateProviderConfig(pc); err != nil {
			return fmt.Errorf("provider: %w", err)
		}
		switch c.Provider.Tier {
		case "", review.ModelTierSmall, review.ModelTierMid, review.ModelTierFrontier:
		default:
			return fmt.Errorf("provider.tier %q is unknown (want small, mid or frontier)", c.Provider.Tier)
		}
	}
	if c.GitHub.Enabled {
		if c.GitHub.APIBase == "" {
			c.GitHub.APIBase = "https://api.github.com"
		}
		if err := review.ValidateAPIBase(c.GitHub.APIBase); err != nil {
			return fmt.Errorf("github.api_base: %w", err)
		}
		c.GitHub.APIBase = strings.TrimSuffix(c.GitHub.APIBase, "/")
		if c.GitHub.WebhookSecretEnv == "" {
			c.GitHub.WebhookSecretEnv = "LOCALCI_GITHUB_WEBHOOK_SECRET"
		}
		c.githubSecret = os.Getenv(c.GitHub.WebhookSecretEnv)
		if c.githubSecret == "" {
			return fmt.Errorf("github enabled but %s is empty", c.GitHub.WebhookSecretEnv)
		}
		if len(c.githubSecret) < 16 {
			c.Warnings = append(c.Warnings, "github webhook secret is shorter than 16 characters — use a long random secret (e.g. 32+ chars)")
		}
		if c.GitHub.TokenEnv == "" {
			c.GitHub.TokenEnv = "LOCALCI_GITHUB_TOKEN"
		}
		c.githubToken = os.Getenv(c.GitHub.TokenEnv)
		if c.githubToken == "" {
			return fmt.Errorf("github enabled but %s is empty", c.GitHub.TokenEnv)
		}
	}
	abs, err := filepath.Abs(c.StateDir)
	if err == nil {
		c.StateDir = abs
	}
	return nil
}

// providerConfig converts the service provider block to a
// review.ProviderConfig (key resolution stays env-based via the
// review package's denylist).
func (c *Config) providerConfig() review.ProviderConfig {
	// The serve config is operator-controlled, so its api_key_env
	// may name a custom variable (repo config may not).
	return review.ProviderConfig{
		BaseURL:         c.Provider.BaseURL,
		Model:           c.Provider.Model,
		EmbeddingsModel: c.Provider.EmbeddingsModel,
	}.WithOperatorAPIKeyEnv(c.Provider.APIKeyEnv).WithOperatorBaseURL()
}

// validateCloneURL restricts operator clone URLs to https (http
// only on loopback), file://, or a local filesystem path. It
// rejects option-shaped values (leading -), ext::/ssh transports
// (command execution / credential prompts), and URLs carrying
// userinfo, query or fragment (embedded credentials).
func validateCloneURL(raw string) error {
	if strings.HasPrefix(raw, "-") {
		return fmt.Errorf("%q must not start with '-'", raw)
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("%q contains whitespace or control characters", raw)
		}
	}
	if i := strings.Index(raw, "://"); i > 0 {
		scheme := strings.ToLower(raw[:i])
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if u.User != nil {
			return fmt.Errorf("%q must not embed userinfo/credentials", raw)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("%q must not carry a query string or fragment", raw)
		}
		switch scheme {
		case "https":
			if u.Host == "" {
				return fmt.Errorf("%q is missing a host", raw)
			}
			return nil
		case "http":
			if review.ValidateAPIBase(raw) != nil {
				return fmt.Errorf("%q: http clone URLs are only allowed for loopback hosts", raw)
			}
			return nil
		case "file":
			return nil
		default:
			return fmt.Errorf("%q: clone URL scheme %q is not allowed (https, loopback http, file, or a local path)", raw, scheme)
		}
	}
	if strings.Contains(raw, "::") {
		return fmt.Errorf("%q: transport-helper (ext::) clone URLs are not allowed", raw)
	}
	if strings.Contains(raw, "@") && strings.Contains(raw, ":") {
		return fmt.Errorf("%q: scp-style ssh clone URLs are not allowed (use https or a local path)", raw)
	}
	return nil // local filesystem path
}

// cloneAuthAllowed reports whether the GitLab token may be sent
// to this clone URL: only https URLs on the configured GitLab
// web host. A clone_url pointing elsewhere never receives it.
func (c *Config) cloneAuthAllowed(cloneURL string) bool {
	u, err := url.Parse(cloneURL)
	if err != nil || u.Scheme != "https" {
		return false
	}
	web, err := url.Parse(c.GitLab.WebBase)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Host, web.Host)
}

// Project returns the allowlist entry for a project path.
func (c *Config) Project(path string) (ProjectConfig, bool) {
	p, ok := c.projectsByPath[path]
	return p, ok
}

// DocstringsEnabled reports whether @localci docstring is on.
func (c *Config) DocstringsEnabled() bool {
	return c.Docstrings == nil || *c.Docstrings
}

// CloneURL derives the HTTPS clone URL for a project. The token
// is never embedded in the URL; git receives it via a
// per-invocation extraHeader (see runner.go).
func (c *Config) CloneURL(p ProjectConfig) string {
	if p.CloneURL != "" {
		return p.CloneURL
	}
	return c.GitLab.WebBase + "/" + p.Path + ".git"
}
