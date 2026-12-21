package remediate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
)

// ErrUnavailable is returned when no AI provider is configured/available.
var ErrUnavailable = errors.New("no AI provider available")

// ErrNoAPIKey is returned when the xAI provider has no XAI_API_KEY.
var ErrNoAPIKey = errors.New("XAI_API_KEY is not set")

// aiModelFromEnv returns the model name for an AI provider: the first
// non-empty value among the named provider-specific variable (OPENAI_MODEL,
// GEMINI_MODEL, CLAUDE_MODEL, …) and the shared CVESCAN_AI_MODEL override that
// the config file sets. It returns "" when none is set, so the caller falls
// back to its own default. The provider-specific variable wins, keeping the
// established precedence.
func aiModelFromEnv(names ...string) string {
	for _, name := range names {
		if m := strings.TrimSpace(os.Getenv(name)); m != "" {
			return m
		}
	}
	if m := strings.TrimSpace(os.Getenv("CVESCAN_AI_MODEL")); m != "" {
		return m
	}
	return ""
}

// cliErrorMessage picks the most informative error text from a failed CLI
// invocation: stderr first, then stdout (some CLIs such as `claude -p` print
// auth and runtime errors to stdout), and finally the exec error itself.
func cliErrorMessage(stderr, stdout string, err error) string {
	if msg := strings.TrimSpace(stderr); msg != "" {
		return msg
	}
	if msg := strings.TrimSpace(stdout); msg != "" {
		return msg
	}
	return err.Error()
}

// lookPath finds an executable on PATH. Tests may replace it.
var lookPath = exec.LookPath

// Provider generates remediation tips for a finding.
type Provider interface {
	Name() string
	Available() bool
	UnavailableHint() string
	Suggest(ctx context.Context, f report.Finding) ([]string, error)
}

// Client selects an AI provider and caches suggestions.
type Client struct {
	provider Provider
	cache    *Cache
}

// NewClient picks a provider from CVESCAN_AI_PROVIDER (default: auto).
func NewClient() *Client {
	return NewClientFor(os.Getenv("CVESCAN_AI_PROVIDER"), NewCache())
}

// NewClientFor builds a client for an explicit provider name
// (auto|xai|chatgpt|openai|gemini|claude|antigravity|agy|opencode).
func NewClientFor(name string, cache *Cache) *Client {
	if cache == nil {
		cache = NewCache()
	}
	return &Client{provider: selectProvider(name), cache: cache}
}

// NewClientWith builds an xAI HTTP client for tests.
func NewClientWith(apiKey, baseURL string, httpClient *http.Client, cache *Cache) *Client {
	if cache == nil {
		cache = NewCache()
	}
	return &Client{
		provider: newXAIProvider(apiKey, baseURL, httpClient),
		cache:    cache,
	}
}

func selectProvider(name string) Provider {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "auto":
		return autoProvider()
	case "xai", "spacexsi", "grok":
		return newXAIProviderFromEnv()
	case "chatgpt", "openai", "gpt":
		return newOpenAIProviderFromEnv()
	case "gemini", "google":
		return newGeminiProviderFromEnv()
	case "claude":
		return newClaudeProviderFromEnv()
	case "antigravity", "agy":
		return newAntigravityProviderFromEnv()
	case "opencode":
		return newOpencodeProviderFromEnv()
	default:
		return &missingProvider{want: name}
	}
}

func autoProvider() Provider {
	// Prefer HTTP API keys first, then local CLIs.
	for _, p := range []Provider{
		newXAIProviderFromEnv(),
		newOpenAIProviderFromEnv(),
		newGeminiProviderFromEnv(),
		newClaudeProviderFromEnv(),
		newAntigravityProviderFromEnv(),
		newOpencodeProviderFromEnv(),
	} {
		if p.Available() {
			return p
		}
	}
	return &missingProvider{want: "auto"}
}

type missingProvider struct{ want string }

func (p *missingProvider) Name() string {
	if p.want == "" || p.want == "auto" {
		return "none"
	}
	return p.want
}
func (p *missingProvider) Available() bool { return false }
func (p *missingProvider) UnavailableHint() string {
	return "set CVESCAN_AI_PROVIDER to xai, chatgpt, gemini, claude, antigravity, or opencode (and configure that provider)"
}
func (p *missingProvider) Suggest(context.Context, report.Finding) ([]string, error) {
	return nil, fmt.Errorf("%w: unknown or unavailable provider %q", ErrUnavailable, p.want)
}

// Name returns the active provider name.
func (c *Client) Name() string {
	if c == nil || c.provider == nil {
		return "none"
	}
	return c.provider.Name()
}

// Available reports whether the selected provider can run.
func (c *Client) Available() bool {
	return c != nil && c.provider != nil && c.provider.Available()
}

// UnavailableHint explains how to enable AI tips.
func (c *Client) UnavailableHint() string {
	if c == nil || c.provider == nil {
		return "no AI provider configured"
	}
	return c.provider.UnavailableHint()
}

// Cached returns cached tips for the active provider.
func (c *Client) Cached(f report.Finding) ([]string, bool) {
	if c == nil || c.cache == nil {
		return nil, false
	}
	return c.cache.Get(c.Name(), f)
}

// Suggest returns AI remediation tips, using the disk cache when possible.
func (c *Client) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	if c == nil || c.provider == nil {
		return nil, ErrUnavailable
	}
	if tips, ok := c.Cached(f); ok {
		return tips, nil
	}
	if !c.provider.Available() {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, c.provider.UnavailableHint())
	}
	tips, err := c.provider.Suggest(ctx, f)
	if err != nil {
		return nil, err
	}
	c.cache.Set(c.Name(), f, tips)
	return tips, nil
}
