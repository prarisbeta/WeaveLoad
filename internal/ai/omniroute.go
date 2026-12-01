package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const defaultOmniRouteModel = "auto"

// OmniRouteProvider talks to an OmniRoute gateway, which speaks the OpenAI
// chat-completions protocol and routes the request to whichever model or
// account is configured behind it. BaseURL is the gateway's /v1 root, for
// example http://192.168.200.55:20128/v1, or an alias URL with the token in
// the path, https://host/api/v1/vscode/<token> (the "VS Code" compatibility URL
// OmniRoute shows). APIKey is optional; when set it goes in the Authorization
// header.
type OmniRouteProvider struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

// errEmptyContent marks a 200 reply with no text in message.content. Routes
// such as openrouter/auto sometimes pick a reasoning model that leaves content
// empty and writes only to a "reasoning" field; another try usually lands on a
// different model.
var errEmptyContent = fmt.Errorf("empty response content")

const emptyContentAttempts = 3

func (p *OmniRouteProvider) Analyze(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	var err error
	for i := 0; i < emptyContentAttempts; i++ {
		var out string
		if out, err = p.analyzeOnce(ctx, systemPrompt, userPrompt); err == nil || err != errEmptyContent {
			return out, err
		}
	}
	return "", err
}

func (p *OmniRouteProvider) analyzeOnce(ctx context.Context, systemPrompt, userPrompt string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(p.BaseURL), "/")
	if base == "" {
		return "", fmt.Errorf("alamat OmniRoute belum dikonfigurasi")
	}
	model := p.Model
	if model == "" {
		model = defaultOmniRouteModel
	}
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
		"temperature": 0.1,
		"max_tokens":  2048, // "auto" may route to a reasoning model whose thinking eats the budget and cuts the JSON
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("content-type", "application/json")
	if p.APIKey != "" {
		req.Header.Set("authorization", "Bearer "+p.APIKey)
	}

	hc := p.Client
	if hc == nil {
		hc = &http.Client{Timeout: 120 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		// The URL may carry the alias token in its path ("/vscode/<token>/"), and
		// *url.Error prints the whole URL. Keep only the underlying cause.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return "", fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("omniroute returned status %d%s", resp.StatusCode, upstreamMessage(resp.Body))
	}

	var res struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}
	if len(res.Choices) == 0 || strings.TrimSpace(res.Choices[0].Message.Content) == "" {
		return "", errEmptyContent
	}
	return res.Choices[0].Message.Content, nil
}

// upstreamMessage extracts the human-readable reason from an OpenAI-style
// error body ({"error":{"message":"..."}}), so "status 402" can say why (no
// credit, quota used up, unknown model). Empty when the body has no message.
// The body is read to at most 4 KiB and the message is cut to 300 characters.
func upstreamMessage(body io.Reader) string {
	raw, err := io.ReadAll(io.LimitReader(body, 4096))
	if err != nil {
		return ""
	}
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := ""
	if json.Unmarshal(raw, &e) == nil {
		msg = e.Error.Message
	}
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return ""
	}
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	return ": " + msg
}
