package remediate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

// claudeProvider shells out to the Claude Code CLI (`claude -p`).
type claudeProvider struct {
	bin string // optional override for tests
}

func (p *claudeProvider) Name() string { return "claude" }

func (p *claudeProvider) Available() bool {
	return p.resolve() != ""
}

func (p *claudeProvider) UnavailableHint() string {
	return "install the Claude Code CLI (`claude`) on PATH, or set CVESCAN_AI_PROVIDER=xai|chatgpt|gemini|opencode"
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

	// --bare/--restricted keep the call non-interactive and tool-light.
	cmd := exec.CommandContext(ctx, bin,
		"-p",
		"--bare",
		"--restricted",
		"--output-format", "text",
		"--system-prompt", systemPrompt,
		userPrompt(f),
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("claude: %s", util.Truncate(msg, 300))
	}
	tips := parseTips(stdout.String())
	if len(tips) == 0 {
		return nil, fmt.Errorf("claude returned no parseable suggestions")
	}
	return tips, nil
}
