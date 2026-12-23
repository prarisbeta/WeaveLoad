//go:build haproxy

// These tests run a real HAProxy. Run them with scripts/test_haproxy.sh.
package blockproof

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"haproxy-gui/internal/haproxycfg"
	"haproxy-gui/internal/runtime"
)

const (
	hapCfg  = "/tmp/hap.cfg"
	mapsDir = "/etc/haproxy/maps/"
)

var hapFrontends = map[string]int{"http_in": 18080, "https_in": 18443}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// hapConfig is a small gateway with the GUI's own blocks installed.
func hapConfig(t *testing.T, logPort int) string {
	t.Helper()
	base := fmt.Sprintf(`global
        log 127.0.0.1:%d local0
        stats socket /var/lib/haproxy/stats mode 660 level admin expose-fd listeners
defaults
        mode http
        log global
        option httplog
        timeout connect 2s
        timeout client 2s
        timeout server 2s
frontend http_in
        bind 127.0.0.1:18080
        http-request set-header X-Forwarded-Proto http
        default_backend web
frontend https_in
        bind 127.0.0.1:18443
        capture request header Host len 64
        default_backend web
backend web
        http-request return status 200
`, logPort)
	names := []string{"http_in", "https_in"}
	cfg, _, err := haproxycfg.EnsureBlocklistDeny(base, names)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _, err = haproxycfg.EnsureProbe(cfg, names)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// startHAProxy checks and starts cfg, optionally taking over from old, and
// waits until both frontends accept connections.
func startHAProxy(t *testing.T, cfg string, old *exec.Cmd) *exec.Cmd {
	t.Helper()
	writeFile(t, hapCfg, cfg)
	if out, err := exec.Command("haproxy", "-c", "-f", hapCfg).CombinedOutput(); err != nil {
		t.Fatalf("haproxy -c: %v\n%s", err, out)
	}
	args := []string{"-db", "-f", hapCfg}
	if old != nil {
		args = append(args, "-x", "/var/lib/haproxy/stats", "-sf", strconv.Itoa(old.Process.Pid))
	}
	cmd := exec.Command("haproxy", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if old != nil {
		_ = old.Wait() // the new process is serving once the old one has left
	}
	for f, port := range hapFrontends {
		waitFor(t, func() bool {
			c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err == nil {
				c.Close()
			}
			return err == nil
		}, f+" to accept")
	}
	return cmd
}

func waitFor(t *testing.T, ok func() bool, what string) {
	t.Helper()
	for i := 0; i < 100; i++ {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestHAProxy_Probe(t *testing.T) {
	out, _ := exec.Command("haproxy", "-v").Output()
	t.Logf("%s", strings.SplitN(string(out), "\n", 2)[0])
	for _, d := range []string{mapsDir, "/var/lib/haproxy"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, mapsDir+"blocklist_ip.lst", "203.0.113.9\n203.0.113.10\n")
	writeFile(t, mapsDir+"allowlist_ip.lst", "203.0.113.10\n")

	logs, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer logs.Close()
	lines := make(chan string, 1000)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := logs.ReadFrom(buf)
			if err != nil {
				return
			}
			lines <- string(buf[:n])
		}
	}()

	cfg := hapConfig(t, logs.LocalAddr().(*net.UDPAddr).Port)
	parent := t // a process must outlive the subtest that starts it
	proc := startHAProxy(parent, cfg, nil)

	cases := []struct {
		name, src, cf string
		want          int
	}{
		{"blocked", "203.0.113.9", "", 403},
		{"clean", "192.0.2.1", "", 204},
		{"allowlisted", "203.0.113.10", "", 204},
		{"cloudflare blocked", "173.245.48.1", "203.0.113.9", 403},
		{"cloudflare clean", "173.245.48.1", "192.0.2.1", 204},
		{"ipv6 clean", "2001:db8::1", "", 204},
	}
	probe := func(t *testing.T, src, cf string, want int) {
		t.Helper()
		var cfIP netip.Addr
		if cf != "" {
			cfIP = netip.MustParseAddr(cf)
		}
		for f := range hapFrontends {
			code, err := Send(context.Background(), haproxycfg.ProbeSocket(f), netip.MustParseAddr(src), cfIP)
			if err != nil || code != want {
				t.Errorf("%s: code=%d err=%v, want %d", f, code, err, want)
			}
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { probe(t, c.src, c.cf, c.want) })
	}

	t.Run("socket permissions", func(t *testing.T) {
		st, err := os.Stat(haproxycfg.ProbeSocket("http_in"))
		if err != nil || st.Mode().Perm() != 0o660 {
			t.Errorf("mode=%v err=%v, want 0660", st, err)
		}
	})

	t.Run("get acl", func(t *testing.T) {
		c := runtime.New("/var/lib/haproxy/stats")
		for _, m := range []struct {
			list, ip string
			want     bool
		}{
			{"blocklist_ip.lst", "203.0.113.9", true}, {"blocklist_ip.lst", "192.0.2.1", false},
			{"allowlist_ip.lst", "203.0.113.10", true}, {"allowlist_ip.lst", "203.0.113.9", false},
		} {
			if got, err := c.MatchACL(mapsDir+m.list, m.ip); err != nil || got != m.want {
				t.Errorf("%s %s: match=%v err=%v", m.list, m.ip, got, err)
			}
		}
	})

	// A normal request after the probes: once its line arrives, any line the
	// probes had caused would have arrived too.
	t.Run("probes are not logged", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "http://127.0.0.1:18080/marker", nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("normal request: %v %v", res, err)
		}
		res.Body.Close()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case l := <-lines:
				if strings.Contains(l, "203.0.113.") || strings.Contains(l, "192.0.2.1") || strings.Contains(l, "gui-probe") {
					t.Errorf("probe was logged: %s", l)
				}
				if strings.Contains(l, "/marker") {
					return
				}
			case <-deadline:
				t.Fatal("the normal request never reached the log")
			}
		}
	})

	t.Run("survives reload", func(t *testing.T) {
		proc = startHAProxy(parent, cfg, proc)
		probe(t, "203.0.113.9", "", 403)
		probe(t, "192.0.2.1", "", 204)
	})

	t.Run("deny rule removed", func(t *testing.T) {
		var kept []string
		for _, l := range strings.Split(cfg, "\n") {
			if !strings.Contains(l, "http-request deny") {
				kept = append(kept, l)
			}
		}
		startHAProxy(parent, strings.Join(kept, "\n"), proc)
		probe(t, "203.0.113.9", "", 204)
	})
}
