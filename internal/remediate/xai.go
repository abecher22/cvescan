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
	defaultBaseURL = "https://api.x.ai/v1"
	defaultModel   = "grok-4.7"
)

type xaiProvider struct {
	apiKey  string
	baseURL string
	model   string
	http    *http.Client
}

func newXAIProviderFromEnv() *xaiProvider {
	p := newXAIProvider(os.Getenv("XAI_API_KEY"), defaultBaseURL, nil)
	if model := aiModelFromEnv("XAI_MODEL"); model != "" {
		p.model = model
	}
	return p
}

func newXAIProvider(apiKey, baseURL string, httpClient *http.Client) *xaiProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	if baseURL == "" {
		baseURL = defaultBaseURL
	}
	return &xaiProvider{
		apiKey:  strings.TrimSpace(apiKey),
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   defaultModel,
		http:    httpClient,
	}
}

func (p *xaiProvider) Name() string { return "xai" }
func (p *xaiProvider) Available() bool {
	return p != nil && p.apiKey != ""
}
func (p *xaiProvider) UnavailableHint() string {
	return "set XAI_API_KEY for the xai provider"
}

func (p *xaiProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	if !p.Available() {
		return nil, ErrNoAPIKey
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
			return nil, fmt.Errorf("xAI HTTP %d: %s", resp.StatusCode, er.Error.Message)
		}
		return nil, fmt.Errorf("xAI HTTP %d: %s", resp.StatusCode, util.Truncate(string(data), 200))
	}

	var out chatResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decoding xAI response: %w", err)
	}
	if len(out.Choices) == 0 || strings.TrimSpace(out.Choices[0].Message.Content) == "" {
		return nil, errors.New("xAI returned no suggestions")
	}
	tips := parseTips(out.Choices[0].Message.Content)
	if len(tips) == 0 {
		return nil, errors.New("xAI returned no parseable suggestions")
	}
	return tips, nil
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatResponse struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}
