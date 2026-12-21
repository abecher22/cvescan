package remediate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

// opencodeProvider shells out to the OpenCode CLI (`opencode run`).
type opencodeProvider struct {
	bin   string // optional override for tests
	model string
}

func newOpencodeProviderFromEnv() *opencodeProvider {
	return &opencodeProvider{model: aiModelFromEnv("OPENCODE_MODEL")}
}

func (p *opencodeProvider) Name() string { return "opencode" }

func (p *opencodeProvider) Available() bool {
	return p.resolve() != ""
}

func (p *opencodeProvider) UnavailableHint() string {
	return "install the OpenCode CLI (`opencode`) on PATH, or set CVESCAN_AI_PROVIDER=xai|chatgpt|gemini|claude|antigravity"
}

func (p *opencodeProvider) resolve() string {
	if p.bin != "" {
		return p.bin
	}
	path, err := lookPath("opencode")
	if err != nil {
		return ""
	}
	return path
}

func (p *opencodeProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	bin := p.resolve()
	if bin == "" {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, p.UnavailableHint())
	}

	prompt := systemPrompt + "\n\n" + userPrompt(f)
	args := []string{
		"run",
		"--archived",
		"--format", "json",
		"--title", "cvescan-remediate",
	}
	if p.model != "" {
		args = append(args, "--model", p.model)
	}
	args = append(args, prompt)
	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := cliErrorMessage(stderr.String(), stdout.String(), err)
		return nil, fmt.Errorf("opencode: %s", util.Truncate(msg, 300))
	}

	text := parseOpenCodeJSON(stdout.Bytes())
	if text == "" {
		text = stdout.String()
	}
	tips := parseTips(text)
	if len(tips) == 0 {
		return nil, fmt.Errorf("opencode returned no parseable suggestions")
	}
	return tips, nil
}

// parseOpenCodeJSON extracts assistant text from NDJSON event lines.
func parseOpenCodeJSON(data []byte) string {
	var parts []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	// OpenCode responses can be long; allow larger lines.
	sc.Buffer(make([]byte, 0, 64*1024), 2<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Part struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"part"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		if ev.Type == "text" && ev.Part.Text != "" {
			parts = append(parts, ev.Part.Text)
		} else if ev.Part.Type == "text" && ev.Part.Text != "" {
			parts = append(parts, ev.Part.Text)
		}
	}
	return strings.Join(parts, "\n")
}
