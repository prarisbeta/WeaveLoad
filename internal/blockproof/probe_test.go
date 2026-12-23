package blockproof

import (
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeHAProxy listens on a unix socket, records what one client sends and
// answers with reply. An empty reply leaves the client waiting.
func fakeHAProxy(t *testing.T, reply string) (string, <-chan string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var sb strings.Builder
		buf := make([]byte, 4096)
		for !strings.Contains(sb.String(), "\r\n\r\n") {
			n, err := c.Read(buf)
			sb.Write(buf[:n])
			if err != nil {
				break
			}
		}
		got <- sb.String()
		if reply == "" {
			_, _ = c.Read(buf) // until the client gives up
			return
		}
		_, _ = c.Write([]byte(reply))
	}()
	return path, got
}

func TestSend_WritesProxyHeaderAndRequest(t *testing.T) {
	cases := []struct{ name, src, cf, prefix string }{
		{"v4", "203.0.113.9", "", "PROXY TCP4 203.0.113.9 127.0.0.1 40000 80\r\nGET / HTTP/1.1\r\nHost: gui-probe.invalid\r\n"},
		{"v6", "2001:db8::1", "", "PROXY TCP6 2001:db8::1 ::1 40000 80\r\n"},
		{"mapped", "::ffff:203.0.113.9", "", "PROXY TCP4 203.0.113.9 "},
		{"cloudflare", "173.245.48.1", "203.0.113.9", "PROXY TCP4 173.245.48.1 "},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sock, got := fakeHAProxy(t, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			var cf netip.Addr
			if c.cf != "" {
				cf = netip.MustParseAddr(c.cf)
			}
			code, err := Send(context.Background(), sock, netip.MustParseAddr(c.src), cf)
			if err != nil || code != 403 {
				t.Fatalf("code=%d err=%v, want 403", code, err)
			}
			sent := <-got
			if !strings.HasPrefix(sent, c.prefix) {
				t.Errorf("sent %q, want prefix %q", sent, c.prefix)
			}
			if has := strings.Contains(sent, "CF-Connecting-IP: 203.0.113.9\r\n"); has != (c.cf != "") {
				t.Errorf("CF-Connecting-IP present=%v in %q", has, sent)
			}
		})
	}
}

func TestSend_RejectsBadSourceBeforeConnecting(t *testing.T) {
	for _, src := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0")} {
		_, err := Send(context.Background(), "/does/not/exist.sock", src, netip.Addr{})
		if err == nil || !strings.Contains(err.Error(), "address") {
			t.Errorf("src %v: err=%v, want an address error", src, err)
		}
	}
	zoned := netip.MustParseAddr("fe80::1%eth0")
	if _, err := Send(context.Background(), "/does/not/exist.sock", netip.MustParseAddr("192.0.2.1"), zoned); err == nil || !strings.Contains(err.Error(), "address") {
		t.Errorf("zoned cfIP: err=%v", err)
	}
}

func TestSend_TimesOut(t *testing.T) {
	sock, _ := fakeHAProxy(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	begin := time.Now()
	if _, err := Send(ctx, sock, netip.MustParseAddr("192.0.2.1"), netip.Addr{}); err == nil {
		t.Fatal("no error from a silent socket")
	}
	if d := time.Since(begin); d > time.Second {
		t.Errorf("gave up after %v", d)
	}
}
