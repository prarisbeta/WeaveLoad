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

func hubWith(t *testing.T, url, pin string, nodes ...string) (*Manager, map[string]string) {
	t.Helper()
	m := newMgr()
	if err := m.EnableHub(url, pin); err != nil {
		t.Fatal(err)
	}
	codes := map[string]string{}
	for _, n := range nodes {
		c, err := m.AddNode(n)
		if err != nil {
			t.Fatal(err)
		}
		codes[n] = c
	}
	return m, codes
}

func TestPairingRoundTripAndValidation(t *testing.T) {
	p := Pairing{HubURL: "https://hub:9443", Token: strings.Repeat("a", 48), Node: "n1"}
	got, err := DecodePairing(p.Encode())
	if err != nil || got != p {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	tok := strings.Repeat("a", 48)
	for _, bad := range []string{
		"", "x", "kgw1.!!",
		Pairing{HubURL: "http://h", Token: tok, Node: "n"}.Encode(),
		Pairing{HubURL: "https://h", Token: "short", Node: "n"}.Encode(),
		Pairing{HubURL: "https://h", Token: tok, Node: "bad name"}.Encode(),
		Pairing{HubURL: "https://h", Token: tok, Node: "n", Pin: "zz"}.Encode(),
		Pairing{HubURL: "https://127.0.0.1:9443", Token: tok, Node: "n"}.Encode(),
		Pairing{HubURL: "https://localhost", Token: tok, Node: "n"}.Encode(),
		Pairing{HubURL: "https://169.254.169.254", Token: tok, Node: "n"}.Encode(),
		Pairing{HubURL: "https://u:p@h", Token: tok, Node: "n"}.Encode(),
	} {
		if _, err := DecodePairing(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTokensArePerNodeHashedAndRevocable(t *testing.T) {
	m, codes := hubWith(t, "https://hub:9443", "", "a", "b")
	pa, _ := DecodePairing(codes["a"])
	pb, _ := DecodePairing(codes["b"])
	if n, ok := m.VerifyToken(pa.Token); !ok || n != "a" {
		t.Fatalf("a: %q %v", n, ok)
	}
	if n, ok := m.VerifyToken(pb.Token); !ok || n != "b" {
		t.Fatalf("b: %q %v", n, ok)
	}
	if _, ok := m.VerifyToken("wrong"); ok {
		t.Fatal("accepted wrong token")
	}
	if _, ok := m.VerifyToken(""); ok {
		t.Fatal("accepted empty token")
	}
	if raw := m.Store.(*memSettings).m[settingsKey]; strings.Contains(raw, pa.Token) || strings.Contains(raw, pb.Token) {
		t.Fatal("hub stored a plain token")
	}
	// re-adding a name rotates its token only
	c2, _ := m.AddNode("a")
	p2, _ := DecodePairing(c2)
	if _, ok := m.VerifyToken(pa.Token); ok {
		t.Fatal("old token for a still valid")
	}
	if _, ok := m.VerifyToken(p2.Token); !ok {
		t.Fatal("new token for a rejected")
	}
	if _, ok := m.VerifyToken(pb.Token); !ok {
		t.Fatal("b broken by rotating a")
	}
	if err := m.RemoveNode("b"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.VerifyToken(pb.Token); ok {
		t.Fatal("revoked token still valid")
	}
	if err := m.Disable(); err != nil || m.HubActive() {
		t.Fatal("disable did not turn hub off")
	}
	if _, ok := m.VerifyToken(p2.Token); ok {
		t.Fatal("token valid after disable")
	}
}

func TestEnableHubValidation(t *testing.T) {
	m := newMgr()
	for _, u := range []string{"http://hub", "https://", "https://hub/path", "https://127.0.0.1:9443"} {
		if err := m.EnableHub(u, ""); err == nil {
			t.Errorf("accepted hub URL %q", u)
		}
	}
	if _, err := m.AddNode("x"); err == nil {
		t.Fatal("AddNode worked before hub was enabled")
	}
	if err := m.EnableHub("https://hub:9443", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.AddNode("bad name!"); err == nil {
		t.Fatal("accepted bad node name")
	}
}

func TestHubBindsTokenToNodeName(t *testing.T) {
	m, codes := hubWith(t, "https://hub:9443", "", "n1", "n2")
	p, _ := DecodePairing(codes["n1"])
	hub := &Hub{Repo: &memRepo{got: map[string][]byte{}}, Active: m.HubActive, Verify: m.VerifyToken}
	post := func(tok, node string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/report", strings.NewReader(`{"node":"`+node+`"}`))
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		hub.ServeHTTP(w, req)
		return w.Code
	}
	if c := post(p.Token, "n1"); c != http.StatusNoContent {
		t.Fatalf("own name: %d", c)
	}
	if c := post(p.Token, "n2"); c != http.StatusForbidden {
		t.Fatalf("spoofed name: %d", c)
	}
	if c := post("nope", "n1"); c != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", c)
	}
}

func TestConnectNodePinsCertificateAndSavesOnlyOnSuccess(t *testing.T) {
	blockLoopbackHubs = false
	t.Cleanup(func() { blockLoopbackHubs = true })

	repo := &memRepo{got: map[string][]byte{}}
	hubMgr := newMgr()
	srv := httptest.NewTLSServer(&Hub{Repo: repo, Active: hubMgr.HubActive, Verify: hubMgr.VerifyToken})
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	good := hex.EncodeToString(sum[:])

	if err := hubMgr.EnableHub(srv.URL, good); err != nil {
		t.Fatal(err)
	}
	code, _ := hubMgr.AddNode("site-b")
	node := newMgr()
	if err := node.ConnectNode(context.Background(), code, collect); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if c := node.Get(); c.Role != RoleNode || c.NodeName != "site-b" {
		t.Fatalf("not saved: %+v", c)
	}
	if _, ok := repo.got["site-b"]; !ok {
		t.Fatal("hub did not receive the test report")
	}

	// wrong pin: refused with the pin message, nothing saved
	_ = hubMgr.EnableHub(srv.URL, strings.Repeat("00", sha256.Size))
	badCode, _ := hubMgr.AddNode("site-c")
	n2 := newMgr()
	if err := n2.ConnectNode(context.Background(), badCode, collect); err != ErrPinMismatch {
		t.Fatalf("want ErrPinMismatch, got %v", err)
	}
	if n2.Get().Role != RoleOff {
		t.Fatal("saved a failed connection")
	}

	// no pin: default verification rejects the self-signed test cert, and the
	// operator only gets a coarse message
	_ = hubMgr.EnableHub(srv.URL, "")
	noPin, _ := hubMgr.AddNode("site-d")
	n3 := newMgr()
	err := n3.ConnectNode(context.Background(), noPin, collect)
	if err == nil || strings.Contains(err.Error(), "x509") {
		t.Fatalf("want coarse error, got %v", err)
	}

	// revoked token: refused
	_ = hubMgr.EnableHub(srv.URL, good)
	rev, _ := hubMgr.AddNode("site-e")
	_ = hubMgr.RemoveNode("site-e")
	if err := newMgr().ConnectNode(context.Background(), rev, collect); err == nil {
		t.Fatal("connected with a revoked token")
	}
}

func TestPinnedClientDoesNotFollowRedirects(t *testing.T) {
	var hit bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	resp, err := PinnedClient("").Post(redir.URL, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hit || resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("followed redirect: hit=%v status=%d", hit, resp.StatusCode)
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
