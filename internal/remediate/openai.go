package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

const (
	openaiBaseURL = "https://api.openai.com/v1"
	openaiModel   = "gpt-4o-mini"
)

// openaiProvider calls OpenAI Chat Completions (ChatGPT).
type openaiProvider struct {
	apiKey  string
	baseURL string
	model   string
	http    *http.Client
}

func newOpenAIProviderFromEnv() *openaiProvider {
	model := strings.TrimSpace(os.Getenv("OPENAI_MODEL"))
	if model == "" {
		model = openaiModel
	}
	return newOpenAIProvider(os.Getenv("OPENAI_API_KEY"), openaiBaseURL, model, nil)
}

func newOpenAIProvider(apiKey, baseURL, model string, httpClient *http.Client) *openaiProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	if baseURL == "" {
		baseURL = openaiBaseURL
	}
	if model == "" {
		model = openaiModel
	}
	return &openaiProvider{
		apiKey:  strings.TrimSpace(apiKey),
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   model,
		http:    httpClient,
	}
}

func (p *openaiProvider) Name() string { return "chatgpt" }
func (p *openaiProvider) Available() bool {
	return p != nil && p.apiKey != ""
}
func (p *openaiProvider) UnavailableHint() string {
	return "set OPENAI_API_KEY for the chatgpt provider"
}

func (p *openaiProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	if !p.Available() {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, p.UnavailableHint())
	}

	body, err := json.Marshal(chatRequest{
		Model: p.model,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userPrompt(f)},
		},
	})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+p.apiKey)

	resp, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var er chatResponse
		_ = json.Unmarshal(data, &er)
		if er.Error != nil && er.Error.Message != "" {
			return nil, fmt.Errorf("OpenAI HTTP %d: %s", resp.StatusCode, er.Error.Message)
		}
		return nil, fmt.Errorf("OpenAI HTTP %d: %s", resp.StatusCode, util.Truncate(string(data), 200))
	}

	var out chatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decoding OpenAI response: %w", err)
	}
	if len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		return nil, errors.New("OpenAI returned no suggestions")
	}
	tips := parseTips(out.Choices[0].Message.Content)
	if len(tips) == 0 {
		return nil, errors.New("OpenAI returned no parseable suggestions")
	}
	return tips, nil
}
