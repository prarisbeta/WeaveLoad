package fleet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/store"
)

type memSettings struct{ m map[string]string }

func (s *memSettings) GetSetting(k string) (string, error) {
	v, ok := s.m[k]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}
func (s *memSettings) SetSetting(k, v string) error { s.m[k] = v; return nil }

type memRepo struct{ got map[string][]byte }

func (r *memRepo) UpsertFleetNode(n string, p []byte, _ time.Time) error { r.got[n] = p; return nil }
func (r *memRepo) ListFleetNodes() (map[string][]byte, map[string]time.Time, error) {
	return r.got, map[string]time.Time{}, nil
}

func collect(_ context.Context, name string) Report { return Report{Node: name, HAProxyUp: true} }

func newMgr() *Manager { return &Manager{Store: &memSettings{m: map[string]string{}}} }

func TestPairingRoundTripAndValidation(t *testing.T) {
	p := Pairing{HubURL: "https://hub:9443", Token: strings.Repeat("a", 48)}
	got, err := DecodePairing(p.Encode())
	if err != nil || got != p {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{"", "x", "kgw1.!!", Pairing{HubURL: "http://h", Token: strings.Repeat("a", 48)}.Encode(), Pairing{HubURL: "https://h", Token: "short"}.Encode(), Pairing{HubURL: "https://h", Token: strings.Repeat("a", 48), Pin: "zz"}.Encode()} {
		if _, err := DecodePairing(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHubWizardTokenIsHashedAndVerified(t *testing.T) {
	m := newMgr()
	code, err := m.EnableHub("https://hub:9443", "")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := DecodePairing(code)
	if !m.HubActive() || !m.VerifyToken(p.Token) || m.VerifyToken("wrong") || m.VerifyToken("") {
		t.Fatal("token verification wrong")
	}
	if raw := m.Store.(*memSettings).m[settingsKey]; strings.Contains(raw, p.Token) {
		t.Fatal("hub stored the plain token")
	}
	if _, err := m.EnableHub("http://hub", ""); err == nil {
		t.Fatal("accepted http hub URL")
	}
	// rotating invalidates the old token
	if _, err := m.EnableHub("https://hub:9443", ""); err != nil {
		t.Fatal(err)
	}
	if m.VerifyToken(p.Token) {
		t.Fatal("old token still valid after rotation")
	}
	if err := m.Disable(); err != nil || m.HubActive() {
		t.Fatal("disable did not turn hub off")
	}
}

func TestHubAcceptsWizardTokenOverHTTP(t *testing.T) {
	m := newMgr()
	code, _ := m.EnableHub("https://hub:9443", "")
	p, _ := DecodePairing(code)
	hub := &Hub{Repo: &memRepo{got: map[string][]byte{}}, Active: m.HubActive, Verify: m.VerifyToken}
	post := func(tok string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/report", strings.NewReader(`{"node":"n1"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		hub.ServeHTTP(w, req)
		return w.Code
	}
	if c := post(p.Token); c != http.StatusNoContent {
		t.Fatalf("good token: %d", c)
	}
	if c := post("nope"); c != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", c)
	}
}

func TestConnectNodePinsCertificateAndSavesOnlyOnSuccess(t *testing.T) {
	hubMgr := newMgr()
	repo := &memRepo{got: map[string][]byte{}}
	hub := &Hub{Repo: repo, Active: hubMgr.HubActive, Verify: hubMgr.VerifyToken}
	srv := httptest.NewTLSServer(hub)
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(pin[:])

	code, _ := hubMgr.EnableHub(srv.URL, good)
	node := newMgr()
	if err := node.ConnectNode(context.Background(), code, "site-b", collect); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if c := node.Get(); c.Role != RoleNode || c.NodeName != "site-b" {
		t.Fatalf("not saved: %+v", c)
	}
	if _, ok := repo.got["site-b"]; !ok {
		t.Fatal("hub did not receive the test report")
	}

	// wrong pin: connection refused, nothing saved
	wrong := strings.Repeat("00", sha256.Size)
	badCode, _ := hubMgr.EnableHub(srv.URL, wrong)
	n2 := newMgr()
	if err := n2.ConnectNode(context.Background(), badCode, "site-c", collect); err == nil {
		t.Fatal("connected despite wrong certificate pin")
	}
	if n2.Get().Role != RoleOff {
		t.Fatal("saved a failed connection")
	}
	// a plain default client rejects the self-signed test cert (no pin)
	noPin, _ := hubMgr.EnableHub(srv.URL, "")
	n3 := newMgr()
	if err := n3.ConnectNode(context.Background(), noPin, "site-d", collect); err == nil {
		t.Fatal("unpinned client trusted a self-signed certificate")
	}
}

func TestConnectNodeRejectsBadName(t *testing.T) {
	code := Pairing{HubURL: "https://h", Token: strings.Repeat("a", 48)}.Encode()
	if err := newMgr().ConnectNode(context.Background(), code, "bad name!", collect); err == nil {
		t.Fatal("accepted bad node name")
	}
}

func TestNormalizePin(t *testing.T) {
	in := strings.ToUpper(strings.Repeat("ab", 32))
	colon := ""
	for i := 0; i < 64; i += 2 {
		colon += in[i:i+2] + ":"
	}
	got, err := NormalizePin(strings.TrimSuffix(colon, ":"))
	if err != nil || got != strings.Repeat("ab", 32) {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := NormalizePin("abc"); err == nil {
		t.Fatal("accepted short pin")
	}
}
