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
	"log"
	"net"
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

// NodeCred is one paired node as the hub knows it: its name and a hash of its
// own token. Tokens are per node, so a leaked token can only report as that
// node and can be revoked alone.
type NodeCred struct {
	Name      string `json:"name"`
	TokenHash string `json:"token_hash"`
}

// Config is the wizard's saved choice. A hub keeps only hashes of the node
// tokens (each token is shown once); a node must keep its token to send.
type Config struct {
	Role     string     `json:"role"`
	Nodes    []NodeCred `json:"nodes,omitempty"`     // hub
	HubURL   string     `json:"hub_url,omitempty"`   // hub: own address; node: where to report
	Pin      string     `json:"pin,omitempty"`       // hex sha256 of the hub's certificate
	NodeName string     `json:"node_name,omitempty"` // node
	Token    string     `json:"token,omitempty"`     // node
}

// ErrPinMismatch is reported when the hub's certificate is not the pinned one.
var ErrPinMismatch = errors.New("sertifikat hub tidak cocok dengan sidik jari yang dipasangkan")

// blockLoopbackHubs refuses hub addresses that point at this machine or a
// link-local address, so the wizard cannot probe local services. Tests turn
// it off to reach an httptest server.
var blockLoopbackHubs = true

// SettingsStore is the key/value storage the wizard persists into.
type SettingsStore interface {
	GetSetting(key string) (string, error)
	SetSetting(key, value string) error
}

// Pairing is what the hub gives the operator for one node.
type Pairing struct {
	HubURL string `json:"u"`
	Token  string `json:"t"`
	Pin    string `json:"f,omitempty"`
	Node   string `json:"n"`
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
	if err := checkHubURL(p.HubURL); err != nil {
		return Pairing{}, err
	}
	if !nodeNameRE.MatchString(p.Node) {
		return Pairing{}, errors.New("nama node di kode pairing tidak valid")
	}
	if len(p.Token) < 16 {
		return Pairing{}, errors.New("token di kode pairing terlalu pendek")
	}
	if p.Pin != "" && !validPin(p.Pin) {
		return Pairing{}, errors.New("sidik jari sertifikat di kode pairing tidak valid")
	}
	return p, nil
}

func checkHubURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return errors.New("alamat hub harus berbentuk https://host:port")
	}
	if blockLoopbackHubs && badHubHost(u.Hostname()) {
		return errors.New("alamat hub tidak boleh menunjuk ke mesin ini")
	}
	return nil
}

func badHubHost(h string) bool {
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast())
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
// file (the file may also hold the private key and chain; only the
// certificate is read).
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
// certificate hashes to pin. With an empty pin it verifies normally. It never
// follows redirects, so the bearer token only ever goes to the hub.
func PinnedClient(pin string) *http.Client {
	c := &http.Client{
		Timeout:       15 * time.Second,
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
					return ErrPinMismatch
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
func (m *Manager) HubActive() bool { return m.Get().Role == RoleHub }

// VerifyToken checks a presented bearer token against the paired nodes and
// returns the node name it is bound to. Every stored hash is compared, so the
// time taken does not reveal which node matched.
func (m *Manager) VerifyToken(got string) (string, bool) {
	c := m.Get()
	if c.Role != RoleHub || got == "" {
		return "", false
	}
	h := []byte(hashToken(got))
	name, ok := "", false
	for _, n := range c.Nodes {
		if subtle.ConstantTimeCompare(h, []byte(n.TokenHash)) == 1 {
			name, ok = n.Name, true
		}
	}
	return name, ok
}

// EnableHub turns this gateway into a hub that knows its own address and
// certificate pin. Existing paired nodes are kept.
func (m *Manager) EnableHub(hubURL, pin string) error {
	if err := checkHubURL(hubURL); err != nil {
		return err
	}
	u, _ := url.Parse(strings.TrimSpace(hubURL))
	if pin != "" {
		var err error
		if pin, err = NormalizePin(pin); err != nil {
			return err
		}
	}
	c := m.Get()
	if c.Role != RoleHub {
		c = Config{Role: RoleHub}
	}
	c.HubURL, c.Pin = "https://"+u.Host, pin
	return m.save(c)
}

// AddNode creates a token for one named node and returns its pairing code.
// The token is not recoverable afterwards; adding the same name again issues a
// new token and invalidates the old one.
func (m *Manager) AddNode(name string) (string, error) {
	c := m.Get()
	if c.Role != RoleHub {
		return "", errors.New("gateway ini belum menjadi hub")
	}
	name = strings.TrimSpace(name)
	if !nodeNameRE.MatchString(name) {
		return "", errors.New("nama node 1-64 karakter: huruf, angka, titik, minus atau garis bawah")
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	nodes := make([]NodeCred, 0, len(c.Nodes)+1)
	for _, n := range c.Nodes {
		if n.Name != name {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) >= MaxNodes {
		return "", errors.New("batas jumlah node tercapai")
	}
	c.Nodes = append(nodes, NodeCred{Name: name, TokenHash: hashToken(token)})
	if err := m.save(c); err != nil {
		return "", err
	}
	return Pairing{HubURL: c.HubURL, Token: token, Pin: c.Pin, Node: name}.Encode(), nil
}

// RemoveNode revokes one node's token.
func (m *Manager) RemoveNode(name string) error {
	c := m.Get()
	nodes := make([]NodeCred, 0, len(c.Nodes))
	for _, n := range c.Nodes {
		if n.Name != name {
			nodes = append(nodes, n)
		}
	}
	c.Nodes = nodes
	return m.save(c)
}

// ConnectNode pairs this gateway to a hub. It does one real push first and
// saves the configuration only if the hub accepts it. Errors shown to the
// operator are deliberately coarse so the form cannot be used to probe
// arbitrary hosts; the detail goes to the server log.
func (m *Manager) ConnectNode(ctx context.Context, code string, collect func(context.Context, string) Report) error {
	p, err := DecodePairing(code)
	if err != nil {
		return err
	}
	cfg := Config{Role: RoleNode, HubURL: p.HubURL, NodeName: p.Node, Token: p.Token, Pin: p.Pin}
	if err := m.agent(cfg, collect).Push(ctx); err != nil {
		log.Printf("fleet connect to %s failed: %v", p.HubURL, err)
		switch {
		case strings.Contains(err.Error(), ErrPinMismatch.Error()):
			return ErrPinMismatch
		case strings.Contains(err.Error(), "HTTP 401"):
			return errors.New("hub menolak token: kode pairing sudah dicabut atau diganti")
		case strings.Contains(err.Error(), "HTTP 403"):
			return errors.New("hub menolak laporan node ini")
		}
		return errors.New("tidak dapat terhubung ke hub; periksa alamat, allowlist GUI hub, dan sertifikatnya")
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
