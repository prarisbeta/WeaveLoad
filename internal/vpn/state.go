// Package vpn keeps the admin VPN: the server's key, the devices allowed in,
// and the texts built from them. Only konsolgw-vpnd, running as root, reads or
// writes the state file.
package vpn

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
)

// DefaultPort is the UDP port the server listens on.
const DefaultPort = 51820

// Peer is one admin device. Its private key is never kept.
type Peer struct {
	Name, PublicKey, IP, CreatedBy string
	CreatedAt                      time.Time
}

// State is what /etc/haproxy-gui/vpn/state.json holds.
type State struct {
	PrivateKey string
	Subnet     string // a /24; the server takes .1
	Endpoint   string // the public address devices connect to
	ListenPort int
	Peers      []Peer
}

var (
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	endpointRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)
)

// GenerateKey returns a WireGuard key pair, base64.
func GenerateKey() (priv, pub string, err error) {
	b := make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	b[0] &= 248
	b[31] = b[31]&127 | 64
	priv = base64.StdEncoding.EncodeToString(b)
	pub, err = PublicKey(priv)
	return priv, pub, err
}

// decodeKey accepts exactly the 44 characters of a base64 32-byte key.
func decodeKey(k string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(k)
	// Re-encoding refuses the other spellings Go decodes to the same bytes.
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != k {
		return nil, errors.New("kunci tidak sah")
	}
	return b, nil
}

// PublicKey is the public half of a base64 private key.
func PublicKey(priv string) (string, error) {
	b, err := decodeKey(priv)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// NewState makes a server with a fresh key and no devices.
func NewState(subnet, endpoint string) (State, error) {
	p, err := netip.ParsePrefix(subnet)
	if err != nil || !p.Addr().Is4() || p.Bits() != 24 || p.Masked() != p {
		return State{}, fmt.Errorf("jaringan %q harus IPv4 /24, misalnya 10.77.1.0/24", subnet)
	}
	if !p.Addr().IsPrivate() {
		return State{}, fmt.Errorf("jaringan %q bukan jaringan privat (10/8, 172.16/12, 192.168/16)", subnet)
	}
	if !endpointRE.MatchString(endpoint) {
		return State{}, fmt.Errorf("alamat server %q tidak sah", endpoint)
	}
	priv, _, err := GenerateKey()
	if err != nil {
		return State{}, err
	}
	return State{PrivateKey: priv, Subnet: subnet, Endpoint: endpoint, ListenPort: DefaultPort}, nil
}

// addr is the n-th address of the subnet.
func (s State) addr(n byte) string {
	p, err := netip.ParsePrefix(s.Subnet)
	if err != nil {
		return ""
	}
	b := p.Addr().As4()
	b[3] = n
	return netip.AddrFrom4(b).String()
}

// ServerIP is the server's address inside the VPN.
func (s State) ServerIP() string { return s.addr(1) }

// Add returns a copy of s with one more device on the lowest free address.
func (s State) Add(name, pubKey, by string, now time.Time) (State, Peer, error) {
	if !nameRE.MatchString(name) {
		return s, Peer{}, errors.New("nama perangkat: 1-32 huruf, angka, titik, _ atau -, diawali huruf atau angka")
	}
	if _, err := decodeKey(pubKey); err != nil {
		return s, Peer{}, err
	}
	used := map[string]bool{}
	for _, p := range s.Peers {
		if strings.EqualFold(p.Name, name) {
			return s, Peer{}, fmt.Errorf("perangkat %q sudah ada", p.Name)
		}
		if p.PublicKey == pubKey {
			return s, Peer{}, errors.New("kunci publik itu sudah terdaftar")
		}
		used[p.IP] = true
	}
	for n := 2; n <= 254; n++ {
		if ip := s.addr(byte(n)); !used[ip] {
			peer := Peer{Name: name, PublicKey: pubKey, IP: ip, CreatedBy: by, CreatedAt: now.UTC()}
			s.Peers = append(slices.Clip(s.Peers), peer)
			return s, peer, nil
		}
	}
	return s, Peer{}, errors.New("jaringan VPN penuh")
}

// Remove returns a copy of s without the named device.
func (s State) Remove(name string) (State, Peer, error) {
	i := slices.IndexFunc(s.Peers, func(p Peer) bool { return strings.EqualFold(p.Name, name) })
	if i < 0 {
		return s, Peer{}, fmt.Errorf("perangkat %q tidak ada", name)
	}
	gone := s.Peers[i]
	s.Peers = slices.Delete(slices.Clone(s.Peers), i, i+1)
	return s, gone, nil
}

// Load reads the state file.
func Load(path string) (State, error) {
	var s State
	b, err := os.ReadFile(path)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, fmt.Errorf("%s rusak: %w", path, err)
	}
	return s, nil
}

// Save writes the state readable by its owner only, replacing the file whole.
func (s State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "state-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// staleLock is how old a lock file must be to belong to a dead process.
const staleLock = 30 * time.Second

// Update changes the state under a lock file, so two admins cannot take the
// same address. Nothing is written when fn fails.
func Update(path string, fn func(State) (State, error)) (State, error) {
	lock := path + ".lock"
	for deadline := time.Now().Add(5 * time.Second); ; {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			f.Close()
			break
		}
		if info, serr := os.Stat(lock); serr == nil && time.Since(info.ModTime()) > staleLock {
			os.Remove(lock)
			continue
		}
		// Windows reports a lock being deleted as access denied.
		if (!errors.Is(err, fs.ErrExist) && !errors.Is(err, fs.ErrPermission)) || time.Now().After(deadline) {
			return State{}, fmt.Errorf("kunci %s: %w", lock, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer os.Remove(lock)
	s, err := Load(path)
	if err != nil {
		return State{}, err
	}
	next, err := fn(s)
	if err != nil {
		return s, err
	}
	return next, next.Save(path)
}
