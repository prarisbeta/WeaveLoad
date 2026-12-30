package vpn

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func key(n int) string {
	b := make([]byte, 32)
	b[0], b[1] = byte(n), byte(n>>8)
	return base64.StdEncoding.EncodeToString(b)
}

func newState(t *testing.T) State {
	t.Helper()
	s, err := NewState("10.77.1.0/24", "103.31.159.8")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func add(t *testing.T, s State, name string, n int) State {
	t.Helper()
	out, _, err := s.Add(name, key(n), "a@b.id", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAdd_GivesNextFreeAddress(t *testing.T) {
	s := add(t, add(t, newState(t), "one", 1), "two", 2)
	if s.Peers[0].IP != "10.77.1.2" || s.Peers[1].IP != "10.77.1.3" {
		t.Fatalf("peers = %+v", s.Peers)
	}
	left, gone, err := s.Remove("ONE")
	if err != nil || gone.Name != "one" || len(s.Peers) != 2 {
		t.Fatalf("remove: %v %+v (original %d peers)", err, gone, len(s.Peers))
	}
	if got := add(t, left, "three", 3); got.Peers[len(got.Peers)-1].IP != "10.77.1.2" {
		t.Errorf("peers = %+v", got.Peers)
	}
	if _, _, err := s.Remove("nope"); err == nil {
		t.Error("removing an unknown device must fail")
	}
}

func TestAdd_Rejects(t *testing.T) {
	s := add(t, newState(t), "laptop", 1)
	for _, c := range []struct{ name, key string }{
		{"", key(2)}, {"-x", key(2)}, {"a b", key(2)}, {"a\nb", key(2)}, {strings.Repeat("a", 33), key(2)},
		{"LAPTOP", key(2)}, {"ok", "abc"}, {"ok", key(1)}, {"ok", key(2) + "\n"},
	} {
		if _, _, err := s.Add(c.name, c.key, "a@b.id", time.Now()); err == nil {
			t.Errorf("Add(%q, %q) accepted", c.name, c.key)
		}
	}
}

func TestAdd_Full(t *testing.T) {
	s := newState(t)
	for i := 0; i < 253; i++ {
		s = add(t, s, fmt.Sprintf("d%d", i), i+1)
	}
	if _, _, err := s.Add("one-more", key(999), "a@b.id", time.Now()); err == nil {
		t.Error("254th device accepted")
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := add(t, newState(t), "one", 1)
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || got.PrivateKey != s.PrivateKey || len(got.Peers) != 1 {
		t.Fatalf("%v %+v", err, got)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

func TestUpdate_CorruptIsLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(`{"PrivateKey":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(path, func(s State) (State, error) { return s, nil }); err == nil {
		t.Fatal("want an error")
	}
	if b, _ := os.ReadFile(path); string(b) != `{"PrivateKey":` {
		t.Errorf("overwritten: %s", b)
	}
}

func TestUpdate_Concurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if err := newState(t).Save(path); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := Update(path, func(s State) (State, error) {
				out, _, err := s.Add(fmt.Sprintf("d%d", i), key(i+1), "a@b.id", time.Now())
				return out, err
			})
			if err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()
	s, err := Load(path)
	ips := map[string]bool{}
	for _, p := range s.Peers {
		ips[p.IP] = true
	}
	if err != nil || len(ips) != 20 {
		t.Errorf("%v: %d addresses", err, len(ips))
	}
}

func TestUAPI(t *testing.T) {
	s := add(t, newState(t), "one", 1)
	s.PrivateKey = key(7)
	got, err := s.UAPI()
	if err != nil {
		t.Fatal(err)
	}
	want := "private_key=07" + strings.Repeat("0", 62) + "\nlisten_port=51820\nreplace_peers=true\n" +
		"public_key=01" + strings.Repeat("0", 62) + "\nallowed_ip=10.77.1.2/32\n"
	if got != want {
		t.Errorf("got %q", got)
	}
}

func TestParseStatus(t *testing.T) {
	got := ParseStatus("private_key=aa\npublic_key=01" + strings.Repeat("0", 62) +
		"\nlast_handshake_time_sec=100\nrx_bytes=5\ntx_bytes=9\npublic_key=02" + strings.Repeat("0", 62) +
		"\nlast_handshake_time_sec=0\nerrno=0\n")
	one := got[key(1)]
	if one.LastHandshake.Unix() != 100 || one.RxBytes != 5 || one.TxBytes != 9 || !got[key(2)].LastHandshake.IsZero() || len(got) != 2 {
		t.Errorf("%+v", got)
	}
}

func TestClientConfig(t *testing.T) {
	got := ClientConfig(ClientParams{PrivateKey: "PRIV", IP: "10.77.1.2", ServerPublicKey: "PUB", Endpoint: "103.31.159.8", Port: 51820, ServerIP: "10.77.1.1"})
	for _, want := range []string{"PrivateKey = PRIV", "Address = 10.77.1.2/32", "PublicKey = PUB",
		"Endpoint = 103.31.159.8:51820", "AllowedIPs = 10.77.1.1/32", "PersistentKeepalive = 25"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "DNS") {
		t.Error("must not set DNS")
	}
}

func TestGenerateKey_PublicMatches(t *testing.T) {
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := PublicKey(priv); err != nil || got != pub || priv == pub {
		t.Errorf("%v %q %q", err, got, pub)
	}
}

func TestNewState_Rejects(t *testing.T) {
	for _, c := range [][2]string{{"10.77.1.0/16", "1.2.3.4"}, {"nope", "1.2.3.4"}, {"10.77.1.0/24", "x y"}, {"10.77.1.0/24", ""}} {
		if _, err := NewState(c[0], c[1]); err == nil {
			t.Errorf("NewState(%q, %q) accepted", c[0], c[1])
		}
	}
}
