package remediate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

// claudeProvider shells out to the Claude Code CLI (`claude -p`).
type claudeProvider struct {
	bin   string // optional override for tests
	model string
}

func newClaudeProviderFromEnv() *claudeProvider {
	return &claudeProvider{model: aiModelFromEnv("CLAUDE_MODEL")}
}

func (p *claudeProvider) Name() string { return "claude" }

func (p *claudeProvider) Available() bool {
	return p.resolve() != ""
}

func (p *claudeProvider) UnavailableHint() string {
	return "install the Claude Code CLI (`claude`) on PATH, or set CVESCAN_AI_PROVIDER=xai|chatgpt|gemini|antigravity|opencode"
}

func (p *claudeProvider) resolve() string {
	if p.bin != "" {
		return p.bin
	}
	path, err := lookPath("claude")
	if err != nil {
		return ""
	}
	return path
}

func (p *claudeProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	bin := p.resolve()
	if bin == "" {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, p.UnavailableHint())
	}

	// Print mode with tools disabled and no session persistence keeps the call
	// non-interactive and stateless while preserving OAuth/keychain auth and
	// user settings (--bare skips OAuth/keychain reads, and --restricted
	// ignores user settings).
	args := []string{
		"-p",
		"--no-session-persistence",
		"--tools", "",
		"--output-format", "text",
		"--system-prompt", systemPrompt,
	}
	if p.model != "" {
		args = append(args, "--model", p.model)
	}
	args = append(args, "--", userPrompt(f))

	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := cliErrorMessage(stderr.String(), stdout.String(), err)
		return nil, fmt.Errorf("claude: %s", util.Truncate(msg, 300))
	}
	tips := parseTips(stdout.String())
	if len(tips) == 0 {
		return nil, fmt.Errorf("claude returned no parseable suggestions")
	}
	return tips, nil
}
