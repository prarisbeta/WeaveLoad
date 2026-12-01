package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOmniRouteProvider_SendsOpenAIRequestAndReadsReply(t *testing.T) {
	var gotAuth, gotPath string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"risk\":\"LOW\"}"}}]}`))
	}))
	defer srv.Close()

	p := &OmniRouteProvider{BaseURL: srv.URL + "/v1/", APIKey: "sk-test", Model: "combo-1"}
	got, err := p.Analyze(context.Background(), "sys", "usr")
	if err != nil || got != `{"risk":"LOW"}` {
		t.Fatalf("Analyze = %q, %v", got, err)
	}
	if gotPath != "/v1/chat/completions" || gotAuth != "Bearer sk-test" || body["model"] != "combo-1" {
		t.Errorf("path=%q auth=%q body=%v", gotPath, gotAuth, body)
	}
}

func TestOmniRouteProvider_NoKeyNoHeaderAndErrors(t *testing.T) {
	var gotAuth string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer srv.Close()
	p := &OmniRouteProvider{BaseURL: srv.URL}
	if _, err := p.Analyze(context.Background(), "s", "u"); err == nil {
		t.Error("empty choices must be an error")
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want none without a key", gotAuth)
	}
	status = http.StatusUnauthorized
	if _, err := p.Analyze(context.Background(), "s", "u"); err == nil {
		t.Error("non-200 must be an error")
	}
	if _, err := (&OmniRouteProvider{}).Analyze(context.Background(), "s", "u"); err == nil {
		t.Error("missing BaseURL must be an error")
	}
}

func TestOmniRouteProvider_RetriesEmptyContent(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 3 { // a reasoning model answered only in "reasoning"
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"","reasoning":"thinking..."}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"final\":{\"answer\":\"ok\"}}"}}]}`))
	}))
	defer srv.Close()
	got, err := (&OmniRouteProvider{BaseURL: srv.URL}).Analyze(context.Background(), "s", "u")
	if err != nil || calls != 3 || !strings.Contains(got, `"answer":"ok"`) {
		t.Fatalf("got %q, %v after %d calls; want success on the 3rd try", got, err, calls)
	}

	calls = 100 // never succeeds: gives up after the attempt limit
	always := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":""}}]}`))
	}))
	defer always.Close()
	if _, err := (&OmniRouteProvider{BaseURL: always.URL}).Analyze(context.Background(), "s", "u"); err == nil {
		t.Error("persistently empty content must be an error")
	}
	if calls != 100+emptyContentAttempts {
		t.Errorf("made %d attempts, want %d", calls-100, emptyContentAttempts)
	}
}

func TestFromEnv_OmniRouteWinsWhenURLSet(t *testing.T) {
	m := map[string]string{"KONSOLGW_OMNIROUTE_URL": "http://gw:20128/v1", "KONSOLGW_GEMINI_API_KEY": "g"}
	p := FromEnv(func(k string) string { return m[k] })
	c, ok := p.(*CachedProvider)
	if !ok {
		t.Fatalf("provider = %T", p)
	}
	if _, ok := c.Inner.(*OmniRouteProvider); !ok {
		t.Errorf("inner = %T, want OmniRoute", c.Inner)
	}
}

func TestOmniRouteProvider_ErrorDoesNotLeakTokenInURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL + "/api/v1/vscode/sk-secret-token"
	srv.Close() // connection refused: the transport error would normally quote the URL
	_, err := (&OmniRouteProvider{BaseURL: base}).Analyze(context.Background(), "s", "u")
	if err == nil {
		t.Fatal("want a connection error")
	}
	if strings.Contains(err.Error(), "sk-secret-token") {
		t.Errorf("error leaks the token: %v", err)
	}
}

func TestOmniRouteProvider_ErrorCarriesUpstreamReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(`{"error":{"message":"quota exhausted for model x"}}`))
	}))
	defer srv.Close()
	_, err := (&OmniRouteProvider{BaseURL: srv.URL}).Analyze(context.Background(), "s", "u")
	if err == nil || !strings.Contains(err.Error(), "402") || !strings.Contains(err.Error(), "quota exhausted for model x") {
		t.Errorf("err = %v, want status and upstream reason", err)
	}
}
