package remediate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/abecher22/cvescan/internal/report"
	"github.com/abecher22/cvescan/internal/util"
)

const (
	geminiBaseURL = "https://generativelanguage.googleapis.com/v1beta"
	geminiModel   = "gemini-2.0-flash"
)

// geminiProvider calls the Gemini generateContent REST API.
type geminiProvider struct {
	apiKey  string
	baseURL string
	model   string
	http    *http.Client
}

func newGeminiProviderFromEnv() *geminiProvider {
	key := strings.TrimSpace(os.Getenv("GEMINI_API_KEY"))
	if key == "" {
		key = strings.TrimSpace(os.Getenv("GOOGLE_API_KEY"))
	}
	model := strings.TrimSpace(os.Getenv("GEMINI_MODEL"))
	if model == "" {
		model = geminiModel
	}
	return newGeminiProvider(key, geminiBaseURL, model, nil)
}

func newGeminiProvider(apiKey, baseURL, model string, httpClient *http.Client) *geminiProvider {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	if baseURL == "" {
		baseURL = geminiBaseURL
	}
	if model == "" {
		model = geminiModel
	}
	return &geminiProvider{
		apiKey:  strings.TrimSpace(apiKey),
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   model,
		http:    httpClient,
	}
}

func (p *geminiProvider) Name() string { return "gemini" }
func (p *geminiProvider) Available() bool {
	return p != nil && p.apiKey != ""
}
func (p *geminiProvider) UnavailableHint() string {
	return "set GEMINI_API_KEY (or GOOGLE_API_KEY) for the gemini provider"
}

type geminiRequest struct {
	SystemInstruction *geminiContent  `json:"systemInstruction,omitempty"`
	Contents          []geminiContent `json:"contents"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text string `json:"text"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []geminiPart `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

func (p *geminiProvider) Suggest(ctx context.Context, f report.Finding) ([]string, error) {
	if !p.Available() {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, p.UnavailableHint())
	}

	body, err := json.Marshal(geminiRequest{
		SystemInstruction: &geminiContent{Parts: []geminiPart{{Text: systemPrompt}}},
		Contents: []geminiContent{{
			Role:  "user",
			Parts: []geminiPart{{Text: userPrompt(f)}},
		}},
	})
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/models/%s:generateContent?key=%s",
		p.baseURL, url.PathEscape(p.model), url.QueryEscape(p.apiKey))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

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
		var er geminiResponse
		_ = json.Unmarshal(data, &er)
		if er.Error != nil && er.Error.Message != "" {
			return nil, fmt.Errorf("Gemini HTTP %d: %s", resp.StatusCode, er.Error.Message)
		}
		return nil, fmt.Errorf("Gemini HTTP %d: %s", resp.StatusCode, util.Truncate(string(data), 200))
	}

	var out geminiResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decoding Gemini response: %w", err)
	}
	var text strings.Builder
	if len(out.Candidates) > 0 {
		for _, part := range out.Candidates[0].Content.Parts {
			text.WriteString(part.Text)
		}
	}
	if strings.TrimSpace(text.String()) == "" {
		return nil, errors.New("Gemini returned no suggestions")
	}
	tips := parseTips(text.String())
	if len(tips) == 0 {
		return nil, errors.New("Gemini returned no parseable suggestions")
	}
	return tips, nil
}
