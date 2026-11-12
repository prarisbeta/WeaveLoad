package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NotifGW delivers a digest through the CNI notification gateway
// (POST {BaseURL}/api/message, form-encoded). The gateway takes one
// recipient per request, so each recipient gets its own request and one
// failure does not stop the rest.
type NotifGW struct {
	BaseURL    string // e.g. http://notifgw.cni.net.id
	APIKey     string
	Recipients []string
	CreatedBy  string
	Client     *http.Client
	// Now defaults to time.Now; overridable for tests.
	Now func() time.Time
}

func (g *NotifGW) Name() string { return "notifgw" }

// Send posts text to every recipient. It fails only when no recipient got it.
func (g *NotifGW) Send(ctx context.Context, text string) error {
	if g.APIKey == "" || len(g.Recipients) == 0 {
		return errors.New("notifgw: apikey or recipients not configured")
	}
	c := g.Client
	if c == nil {
		// The gateway can take over 15 s on a cold connection yet still record
		// the message, so a short timeout would only cause duplicates.
		c = &http.Client{Timeout: 30 * time.Second}
	}
	now := time.Now
	if g.Now != nil {
		now = g.Now
	}
	created := now().In(time.FixedZone("WIB", 7*3600)).Format("2006-01-02 15:04:05")
	ok := 0
	var last error
	for _, rcpt := range g.Recipients {
		rcpt = strings.TrimSpace(rcpt)
		if rcpt == "" {
			continue
		}
		form := url.Values{
			"recipient":    {rcpt},
			"title":        {"Peringatan keamanan gateway"},
			"message":      {text},
			"apikey":       {g.APIKey},
			"created_date": {created},
			"created_by":   {g.CreatedBy},
		}
		if err := g.post(ctx, c, form); err != nil {
			last = err
			continue
		}
		ok++
	}
	if ok == 0 {
		if last == nil {
			last = errors.New("no recipient")
		}
		return fmt.Errorf("notifgw: %w", last)
	}
	return nil
}

func (g *NotifGW) post(ctx context.Context, c *http.Client, form url.Values) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(g.BaseURL, "/")+"/api/message", strings.NewReader(form.Encode()))
	if err != nil {
		return redactURL(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.Do(req)
	if err != nil {
		return redactURL(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	// The gateway answers 502 for a message it already has: it did arrive.
	if resp.StatusCode == http.StatusBadGateway && strings.Contains(string(body), "sudah ada sebelumnya") {
		return nil
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}
