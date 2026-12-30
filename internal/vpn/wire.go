package vpn

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// UAPI is the whole device configuration in WireGuard's "key=value" form.
func (s State) UAPI() (string, error) {
	priv, err := decodeKey(s.PrivateKey)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%x\nlisten_port=%d\nreplace_peers=true\n", priv, s.ListenPort)
	for _, p := range s.Peers {
		pub, err := decodeKey(p.PublicKey)
		if err != nil {
			return "", fmt.Errorf("perangkat %s: %w", p.Name, err)
		}
		fmt.Fprintf(&b, "public_key=%x\nallowed_ip=%s/32\n", pub, p.IP)
	}
	return b.String(), nil
}

// AddUAPI lets one device in and RemoveUAPI revokes one. A running tunnel is
// changed one device at a time: sending UAPI() again would drop every session.
func AddUAPI(p Peer) (string, error) {
	pub, err := decodeKey(p.PublicKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("public_key=%x\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", pub, p.IP), nil
}

// RemoveUAPI: see AddUAPI.
func RemoveUAPI(p Peer) (string, error) {
	pub, err := decodeKey(p.PublicKey)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("public_key=%x\nremove=true\n", pub), nil
}

// PeerStatus is what the running tunnel knows about one device.
type PeerStatus struct {
	LastHandshake    time.Time // zero: never connected
	RxBytes, TxBytes int64
}

// ParseStatus reads a UAPI "get" answer, keyed by base64 public key.
func ParseStatus(get string) map[string]PeerStatus {
	out := map[string]PeerStatus{}
	cur := ""
	for _, line := range strings.Split(get, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		if k == "public_key" {
			cur = ""
			if raw, err := hex.DecodeString(v); err == nil && len(raw) == 32 {
				cur = base64.StdEncoding.EncodeToString(raw)
				out[cur] = PeerStatus{}
			}
			continue
		}
		p, ok := out[cur]
		if !ok {
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			if n > 0 {
				p.LastHandshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			p.RxBytes = n
		case "tx_bytes":
			p.TxBytes = n
		}
		out[cur] = p
	}
	return out
}

// Status is what "konsolgw-vpnd status" prints. It holds no private key.
type Status struct {
	Running         bool
	ServerPublicKey string
	Endpoint        string
	Port            int
	ServerIP        string
	Peers           []DeviceStatus
}

// DeviceStatus is a device with its live figures.
type DeviceStatus struct {
	Peer
	PeerStatus
}

// ClientParams is everything a device's profile needs.
type ClientParams struct {
	PrivateKey, IP, ServerPublicKey, Endpoint, ServerIP string
	Port                                                int
}

// ClientConfig is the profile file. Only the server is reached through the
// tunnel: the device keeps its own internet and DNS.
func ClientConfig(p ClientParams) string {
	return fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = %s/32

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = %s/32
PersistentKeepalive = 25
`, p.PrivateKey, p.IP, p.ServerPublicKey, net.JoinHostPort(p.Endpoint, strconv.Itoa(p.Port)), p.ServerIP)
}
