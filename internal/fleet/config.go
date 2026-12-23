package fleet

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"haproxy-gui/internal/store"
)

// Roles a gateway can play in a fleet, chosen in the setup wizard.
const (
	RoleOff  = "off"
	RoleHub  = "hub"
	RoleNode = "node"
)

const (
	settingsKey = "fleet.config"
	pairPrefix  = "kgw1."
)

// Config is the wizard's saved choice. A hub keeps only a hash of the shared
// token (the token itself is shown once); a node must keep the token to send.
type Config struct {
	Role      string `json:"role"`
	TokenHash string `json:"token_hash,omitempty"` // hub: hex sha256 of the token
	HubURL    string `json:"hub_url,omitempty"`    // node
	NodeName  string `json:"node_name,omitempty"`  // node
	Token     string `json:"token,omitempty"`      // node
	Pin       string `json:"pin,omitempty"`        // node: hex sha256 of the hub's certificate
}

// SettingsStore is the key/value storage the wizard persists into.
type SettingsStore interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
}

// Pairing is what the hub gives the operator and the node consumes.
type Pairing struct {
	HubURL string `json:"u"`
	Token  string `json:"t"`
	Pin    string `json:"f,omitempty"`
}

// Encode renders the pairing as one copy-paste string.
func (p Pairing) Encode() string {
	b, _ := json.Marshal(p)
	return pairPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// DecodePairing parses and validates a pairing code.
func DecodePairing(code string) (Pairing, error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, pairPrefix) {
		return Pairing{}, errors.New("kode pairing tidak dikenali")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(code, pairPrefix))
	if err != nil {
		return Pairing{}, errors.New("kode pairing rusak")
	}
	var p Pairing
	if err := json.Unmarshal(raw, &p); err != nil {
		return Pairing{}, errors.New("kode pairing rusak")
	}
	u, err := url.Parse(p.HubURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Pairing{}, errors.New("alamat hub di kode pairing harus https")
	}
	if len(p.Token) < 16 {
		return Pairing{}, errors.New("token di kode pairing terlalu pendek")
	}
	if p.Pin != "" && !validPin(p.Pin) {
		return Pairing{}, errors.New("sidik jari sertifikat di kode pairing tidak valid")
	}
	return p, nil
}

func validPin(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// NormalizePin accepts "AA:BB:..." or plain hex and returns lowercase hex.
func NormalizePin(s string) (string, error) {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
	if !validPin(s) {
		return "", errors.New("sidik jari SHA-256 harus 64 digit hex")
	}
	return s, nil
}

// CertFingerprint returns the hex SHA-256 of the first certificate in a PEM
// file (the file may also hold the private key and chain).
func CertFingerprint(pemPath string) (string, error) {
	data, err := os.ReadFile(pemPath)
	if err != nil {
		return "", err
	}
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			return "", errors.New("no certificate in " + pemPath)
		}
		if blk.Type == "CERTIFICATE" {
			sum := sha256.Sum256(blk.Bytes)
			return hex.EncodeToString(sum[:]), nil
		}
	}
}

// PinnedClient returns an HTTP client that accepts only a hub whose leaf
// certificate hashes to pin. With an empty pin it verifies normally.
func PinnedClient(pin string) *http.Client {
	c := &http.Client{
		Timeout: 15 * time.Second,
		// Never follow redirects: the bearer token must only go to the hub.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if pin == "" {
		return c
	}
	want, _ := hex.DecodeString(pin)
	c.Transport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// Verification is replaced by the pin below, never skipped.
			InsecureSkipVerify: true, //nolint:gosec
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("hub presented no certificate")
				}
				sum := sha256.Sum256(raw[0])
				if subtle.ConstantTimeCompare(sum[:], want) != 1 {
					return errors.New("sertifikat hub tidak cocok dengan sidik jari yang dipasangkan")
				}
				return nil
			},
		},
	}
	return c
}

func hashToken(t string) string {
	sum := sha256.Sum256([]byte(t))
	return hex.EncodeToString(sum[:])
}

// Manager owns the saved fleet configuration.
type Manager struct {
	Store SettingsStore

	mu    sync.Mutex
	cache Config
	have  bool
}

// Get returns the saved config (RoleOff when nothing is saved).
func (m *Manager) Get() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.have {
		return m.cache
	}
	cfg := Config{Role: RoleOff}
	raw, err := m.Store.GetSetting(settingsKey)
	if err == nil {
		var c Config
		if json.Unmarshal([]byte(raw), &c) == nil && c.Role != "" {
			cfg = c
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return cfg // do not cache a transient read failure
	}
	m.cache, m.have = cfg, true
	return cfg
}

func (m *Manager) save(c Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := m.Store.SetSetting(settingsKey, string(b)); err != nil {
		return err
	}
	m.mu.Lock()
	m.cache, m.have = c, true
	m.mu.Unlock()
	return nil
}

// HubActive reports whether the wizard made this gateway a hub.
func (m *Manager) HubActive() bool { return m.Get().Role == RoleHub && m.Get().TokenHash != "" }

// VerifyToken checks a presented bearer token against the wizard's hub token.
func (m *Manager) VerifyToken(got string) bool {
	c := m.Get()
	if c.Role != RoleHub || c.TokenHash == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashToken(got)), []byte(c.TokenHash)) == 1
}

// EnableHub turns this gateway into a hub with a fresh token and returns the
// pairing code. The token is not recoverable afterwards; calling again rotates
// it and disconnects nodes paired with the old one.
func (m *Manager) EnableHub(hubURL, pin string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(hubURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" {
		return "", errors.New("alamat hub harus berbentuk https://host:port")
	}
	if pin != "" {
		if pin, err = NormalizePin(pin); err != nil {
			return "", err
		}
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	if err := m.save(Config{Role: RoleHub, TokenHash: hashToken(token)}); err != nil {
		return "", err
	}
	return Pairing{HubURL: "https://" + u.Host, Token: token, Pin: pin}.Encode(), nil
}

// ConnectNode pairs this gateway to a hub. It does one real push first and
// saves the configuration only if the hub accepts it.
func (m *Manager) ConnectNode(ctx context.Context, code, name string, collect func(context.Context, string) Report) error {
	p, err := DecodePairing(code)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if !nodeNameRE.MatchString(name) {
		return errors.New("nama node 1-64 karakter: huruf, angka, titik, minus atau garis bawah")
	}
	cfg := Config{Role: RoleNode, HubURL: p.HubURL, NodeName: name, Token: p.Token, Pin: p.Pin}
	if err := m.agent(cfg, collect).Push(ctx); err != nil {
		return fmt.Errorf("uji kirim ke hub gagal: %w", err)
	}
	return m.save(cfg)
}

// Disable returns this gateway to standalone. Reports already stored stay.
func (m *Manager) Disable() error { return m.save(Config{Role: RoleOff}) }

func (m *Manager) agent(c Config, collect func(context.Context, string) Report) *Agent {
	return &Agent{
		HubURL: c.HubURL, Token: c.Token, Client: PinnedClient(c.Pin),
		Collect: func(ctx context.Context) Report { return collect(ctx, c.NodeName) },
	}
}

// RunAgent pushes every interval while the saved role is node, re-reading the
// configuration each round so the wizard takes effect without a restart.
func (m *Manager) RunAgent(ctx context.Context, interval time.Duration, collect func(context.Context, string) Report, logf func(string, ...any)) {
	tick := func() {
		c := m.Get()
		if c.Role != RoleNode {
			return
		}
		if err := m.agent(c, collect).Push(ctx); err != nil && logf != nil {
			logf("fleet agent: %v", err)
		}
	}
	tick()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
