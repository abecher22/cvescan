package remediate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/abecher22/cvescan/internal/report"
)

func TestSuggestRequiresAPIKey(t *testing.T) {
	c := NewClientWith("", "http://example.invalid", nil, NewCacheAt(t.TempDir()))
	_, err := c.Suggest(context.Background(), report.Finding{CVEID: "CVE-1", App: "A"})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "XAI_API_KEY") && err != ErrNoAPIKey && err != ErrUnavailable {
		// Suggest wraps provider errors; accept either form.
		if !strings.Contains(err.Error(), "unavailable") && !strings.Contains(err.Error(), "XAI_API_KEY") {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestSuggestHTTPSuccessAndCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chat/completions" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer test-key") {
			t.Fatalf("auth = %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(chatResponse{
			Choices: []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			}{{Message: struct {
				Content string `json:"content"`
			}{Content: "- Update the app\n- Review the vendor advisory\n"}}},
		})
	}))
	defer srv.Close()

	dir := t.TempDir()
	c := NewClientWith("test-key", srv.URL, srv.Client(), NewCacheAt(dir))
	if c.Name() != "xai" {
		t.Fatalf("name = %s", c.Name())
	}
	f := report.Finding{CVEID: "CVE-2026-1", App: "Safari", AppVersion: "18.0", AffectedRange: "<18.1"}

	tips, err := c.Suggest(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(tips) != 2 || tips[0] != "Update the app" {
		t.Fatalf("tips = %v", tips)
	}

	entries, _ := os.ReadDir(dir)
	if len(entries) == 0 {
		t.Fatal("expected cache file")
	}
	tips2, ok := c.Cached(f)
	if !ok || len(tips2) != 2 {
		t.Fatalf("cache = %v ok=%v", tips2, ok)
	}
}

func TestSuggestHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
	}))
	defer srv.Close()

	c := NewClientWith("bad", srv.URL, srv.Client(), NewCacheAt(t.TempDir()))
	_, err := c.Suggest(context.Background(), report.Finding{CVEID: "CVE-1", App: "A"})
	if err == nil || !strings.Contains(err.Error(), "bad key") {
		t.Fatalf("err = %v", err)
	}
}

func TestCacheExpiry(t *testing.T) {
	dir := t.TempDir()
	c := NewCacheAt(dir)
	f := report.Finding{CVEID: "CVE-1", App: "A", AppVersion: "1", AffectedRange: "<2"}
	c.Set("xai", f, []string{"tip"})
	// The cache stores one file per key under the directory.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("cache dir holds %d entries, want 1", len(entries))
	}
	p := filepath.Join(dir, entries[0].Name())
	past := time.Now().Add(-8 * 24 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.Get("xai", f); ok {
		t.Fatal("expected expired cache miss")
	}
}

func TestCacheConcurrentSet(t *testing.T) {
	// Concurrent writers for the same key must not race on a shared temp
	// file: every writer publishes through its own uniquely named one.
	c := NewCacheAt(t.TempDir())
	f := report.Finding{CVEID: "CVE-1", App: "A"}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Set("xai", f, []string{fmt.Sprintf("tip-%d", i)})
		}()
	}
	wg.Wait()
	if _, ok := c.Get("xai", f); !ok {
		t.Fatal("expected a cached entry after concurrent sets")
	}
}

func TestParseTips(t *testing.T) {
	got := parseTips("1. First\n- Second\n* Third\n\n")
	if len(got) != 3 || got[0] != "First" || got[1] != "Second" || got[2] != "Third" {
		t.Fatalf("got %v", got)
	}
}

func TestParseOpenCodeJSON(t *testing.T) {
	raw := strings.Join([]string{
		`{"type":"step_start","part":{"type":"step-start"}}`,
		`{"type":"text","part":{"type":"text","text":"- first tip"}}`,
		`{"type":"text","part":{"type":"text","text":"- second tip"}}`,
		`{"type":"step_finish","part":{"type":"step-finish"}}`,
	}, "\n")
	got := parseOpenCodeJSON([]byte(raw))
	tips := parseTips(got)
	if len(tips) != 2 || tips[0] != "first tip" || tips[1] != "second tip" {
		t.Fatalf("got %q tips=%v", got, tips)
	}
}

func TestSelectProviderClaudeOpencode(t *testing.T) {
	old := lookPath
	t.Cleanup(func() { lookPath = old })

	lookPath = func(file string) (string, error) {
		if file == "claude" {
			return "/usr/bin/claude", nil
		}
		return "", os.ErrNotExist
	}
	c := NewClientFor("claude", NewCacheAt(t.TempDir()))
	if c.Name() != "claude" || !c.Available() {
		t.Fatalf("claude: name=%s available=%v", c.Name(), c.Available())
	}

	lookPath = func(file string) (string, error) {
		if file == "opencode" {
			return "/usr/bin/opencode", nil
		}
		return "", os.ErrNotExist
	}
	c = NewClientFor("opencode", NewCacheAt(t.TempDir()))
	if c.Name() != "opencode" || !c.Available() {
		t.Fatalf("opencode: name=%s available=%v", c.Name(), c.Available())
	}
}

func TestAutoPrefersXAIWhenKeyed(t *testing.T) {
	t.Setenv("XAI_API_KEY", "test-key")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("GEMINI_API_KEY", "")
	c := NewClientFor("auto", NewCacheAt(t.TempDir()))
	if c.Name() != "xai" {
		t.Fatalf("auto with XAI_API_KEY selected %s", c.Name())
	}
}

func TestChatGPTSuggest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(chatResponse{
			Choices: []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			}{{Message: struct {
				Content string `json:"content"`
			}{Content: "- Patch via App Store\n"}}},
		})
	}))
	defer srv.Close()

	p := newOpenAIProvider("sk-test", srv.URL, "gpt-4o-mini", srv.Client())
	c := &Client{provider: p, cache: NewCacheAt(t.TempDir())}
	tips, err := c.Suggest(context.Background(), report.Finding{CVEID: "CVE-1", App: "Safari"})
	if err != nil || len(tips) != 1 || tips[0] != "Patch via App Store" {
		t.Fatalf("tips=%v err=%v", tips, err)
	}
	if c.Name() != "chatgpt" {
		t.Fatalf("name=%s", c.Name())
	}
}

func TestGeminiSuggest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Path, ":generateContent") {
			t.Fatalf("path=%s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"- Update macOS\n- Check Apple advisories\n"}]}}]}`))
	}))
	defer srv.Close()

	p := newGeminiProvider("gkey", srv.URL, "gemini-2.0-flash", srv.Client())
	c := &Client{provider: p, cache: NewCacheAt(t.TempDir())}
	tips, err := c.Suggest(context.Background(), report.Finding{CVEID: "CVE-1", App: "macOS"})
	if err != nil || len(tips) != 2 {
		t.Fatalf("tips=%v err=%v", tips, err)
	}
	if c.Name() != "gemini" {
		t.Fatalf("name=%s", c.Name())
	}
}

func TestSelectChatGPTAndGemini(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "sk-test")
	t.Setenv("GEMINI_API_KEY", "gkey")
	if NewClientFor("chatgpt", NewCacheAt(t.TempDir())).Name() != "chatgpt" {
		t.Fatal("chatgpt")
	}
	if NewClientFor("openai", NewCacheAt(t.TempDir())).Name() != "chatgpt" {
		t.Fatal("openai alias")
	}
	if NewClientFor("gemini", NewCacheAt(t.TempDir())).Name() != "gemini" {
		t.Fatal("gemini")
	}
	if NewClientFor("google", NewCacheAt(t.TempDir())).Name() != "gemini" {
		t.Fatal("google alias")
	}
}
