package vpn

import (
	"strings"
	"testing"
	"time"
)

// The same 32 bytes have other base64 spellings; accepting one would let a key
// be registered twice and survive its own revocation.
func TestAdd_RejectsOtherSpellingOfAKey(t *testing.T) {
	s, err := NewState("10.77.1.0/24", "103.31.159.8")
	if err != nil {
		t.Fatal(err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	_, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other := pub[:42] + string(alphabet[strings.IndexByte(alphabet, pub[42])|1]) + "="
	for _, k := range []string{other, pub[:20] + "\n" + pub[20:43]} {
		if _, _, err := s.Add("x", k, "a@b.id", time.Now()); err == nil {
			t.Errorf("accepted %q for %q", k, pub)
		}
	}
}

// A public /24 on wg0 would hijack the route to those addresses, possibly the
// server's own gateway.
func TestNewState_RefusesPublicNetwork(t *testing.T) {
	for _, n := range []string{"103.31.159.0/24", "8.8.8.0/24", "127.0.0.0/24"} {
		if _, err := NewState(n, "103.31.159.8"); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
}
