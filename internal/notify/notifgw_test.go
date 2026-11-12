package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNotifGW_OneRequestPerRecipientAndFormBody(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path != "/api/message" || r.FormValue("apikey") != "k" || r.FormValue("created_by") != "gw" {
			t.Errorf("bad request: %s %v", r.URL.Path, r.PostForm)
		}
		got = append(got, r.FormValue("recipient"))
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()
	g := &NotifGW{BaseURL: srv.URL, APIKey: "k", CreatedBy: "gw", Recipients: []string{"a@cni.net.id", " ", "b@cni.net.id"}}
	if err := g.Send(context.Background(), "x"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Errorf("recipients hit = %v, want 2", got)
	}
}

func TestNotifGW_DuplicateIsSuccessAndFailureReported(t *testing.T) {
	dup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(502)
		_, _ = w.Write([]byte(`{"message":"Data yang dikirimkan sudah ada sebelumnya"}`))
	}))
	defer dup.Close()
	g := &NotifGW{BaseURL: dup.URL, APIKey: "k", Recipients: []string{"a"}}
	if err := g.Send(context.Background(), "x"); err != nil {
		t.Errorf("duplicate must count as delivered: %v", err)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer bad.Close()
	g = &NotifGW{BaseURL: bad.URL, APIKey: "k", Recipients: []string{"a"}}
	if err := g.Send(context.Background(), "x"); err == nil {
		t.Error("expected error when no recipient got the message")
	}
	if err := (&NotifGW{}).Send(context.Background(), "x"); err == nil {
		t.Error("expected error when unconfigured")
	}
}
