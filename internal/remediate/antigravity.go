package remediate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

// antigravityProvider shells out to the Google Antigravity CLI (`agy -p`).
type antigravityProvider struct {
	bin   string // optional override for tests
	model string
}

func newAntigravityProviderFromEnv() *antigravityProvider {
	return &antigravityProvider{model: aiModelFromEnv("ANTIGRAVITY_MODEL", "AGY_MODEL")}
}

func (p *antigravityProvider) Name() string { return "antigravity" }

func (p *antigravityProvider) Available() bool {
	return p.resolve() != ""
}

func (p *antigravityProvider) UnavailableHint() string {
	return "install the Antigravity CLI (`agy`) on PATH, or set CVESCAN_AI_PROVIDER=xai|chatgpt|gemini|claude|opencode"
}

func (p *antigravityProvider) resolve() string {
	if p.bin != "" {
		return p.bin
	}
	path, err := lookPath("agy")
	if err != nil {
		return ""
	}
	return path
}

func (p *antigravityProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	bin := p.resolve()
	if bin == "" {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, p.UnavailableHint())
	}

	// Print mode runs a single prompt non-interactively; disabling slash
	// commands keeps paths or slashes in CVE text from triggering skills.
	prompt := systemPrompt + "\n\n" + userPrompt(f)
	args := []string{
		"--output-format", "text",
		"--disable-slash-commands",
	}
	if p.model != "" {
		args = append(args, "--model", p.model)
	}
	args = append(args, "-p", prompt)

	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := cliErrorMessage(stderr.String(), stdout.String(), err)
		return nil, fmt.Errorf("antigravity: %s", util.Truncate(msg, 300))
	}
	tips := parseTips(stdout.String())
	if len(tips) == 0 {
		return nil, fmt.Errorf("antigravity returned no parseable suggestions")
	}
	return tips, nil
}
