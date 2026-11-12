package haproxycfg

import (
	"reflect"
	"strings"
	"testing"
)

const wafFront = "http-request set-var(txn.waf.app) str(main)\nfilter spoe engine waf config /etc/haproxy/waf.cfg\nhttp-request send-spoe-group waf waf-req\n"
const wafBackend = "backend waf_agent\n    mode tcp\n    server waf1 127.0.0.1:9000 maxconn 1000\n"

const wafBase = `global
        maxconn 1

frontend http_in
        bind :80
        default_backend http_a

frontend https_in
        bind :443 ssl crt /etc/ssl/x.pem
        capture request header Host len 64
        use_backend %[req.hdr(host),lower,map(/etc/haproxy/maps/hosts_https.map)]
        default_backend https_a

backend https_a
        server a 10.0.0.1:443
`

func TestSetWAF_ConnectsOnlyTheNamedFrontendBeforeRouting(t *testing.T) {
	got, err := SetWAF(wafBase, "https_in", true, wafFront, wafBackend)
	if err != nil {
		t.Fatal(err)
	}
	fe := got[strings.Index(got, "frontend https_in"):strings.Index(got, "backend https_a")]
	if strings.Index(fe, "send-spoe-group") < 0 || strings.Index(fe, "send-spoe-group") > strings.Index(fe, "use_backend") {
		t.Errorf("the WAF lines must come before use_backend:\n%s", fe)
	}
	if strings.Contains(got[:strings.Index(got, "frontend https_in")], "spoe") {
		t.Error("another frontend was touched")
	}
	if !strings.Contains(got, "\nbackend waf_agent\n") || !WAFConnected(got) {
		t.Errorf("backend or marker missing:\n%s", got)
	}
}

func TestSetWAF_IsIdempotentAndRemovesCleanly(t *testing.T) {
	on, _ := SetWAF(wafBase, "https_in", true, wafFront, wafBackend)
	again, err := SetWAF(on, "https_in", true, wafFront, wafBackend)
	if err != nil || again != on {
		t.Errorf("connecting twice changed the text (err=%v)", err)
	}
	off, err := SetWAF(on, "https_in", false, wafFront, wafBackend)
	if err != nil || off != wafBase {
		t.Errorf("removing must restore the original, got (err=%v):\n%s", err, off)
	}
	if none, _ := SetWAF(wafBase, "https_in", false, wafFront, wafBackend); none != wafBase {
		t.Error("removing when nothing is connected must change nothing")
	}
	if _, err := SetWAF(wafBase, "missing", true, wafFront, wafBackend); err == nil {
		t.Error("an unknown frontend must be an error")
	}
}

func TestSetWAF_KeepsAnExistingAgentBackend(t *testing.T) {
	withBackend := wafBase + "\n" + wafBackend
	got, _ := SetWAF(withBackend, "https_in", true, wafFront, wafBackend)
	if n := strings.Count(got, "backend waf_agent"); n != 1 {
		t.Errorf("backend waf_agent appears %d times, want 1", n)
	}
}

func TestSetWAFBlock(t *testing.T) {
	on, _ := SetWAF(wafBase, "https_in", true, wafFront, wafBackend)
	if _, err := SetWAFBlock(wafBase, true, nil); err != ErrWAFNotConnected {
		t.Errorf("blocking without a connection = %v, want ErrWAFNotConnected", err)
	}

	all, err := SetWAFBlock(on, true, nil)
	if err != nil || !WAFBlocking(all) || WAFBlockHosts(all) != nil {
		t.Fatalf("block all: err=%v blocking=%v hosts=%v", err, WAFBlocking(all), WAFBlockHosts(all))
	}
	if !strings.Contains(all, "deny_status 403 if "+WAFDenyCond) || strings.Contains(all, "txn.waf.error") {
		t.Errorf("deny line wrong:\n%s", all)
	}
	// The deny line sits inside the fenced frontend block, ahead of its end marker.
	if strings.Index(all, WAFDenyMark) > strings.Index(all, WAFEnd) {
		t.Error("the deny line must be inside the WAF block")
	}

	some, err := SetWAFBlock(all, true, []string{"platinum.net.id", "www.platinum.net.id"})
	if err != nil || strings.Count(some, WAFDenyMark) != 1 {
		t.Fatalf("switching scope must replace the line, not add one (err=%v):\n%s", err, some)
	}
	if got := WAFBlockHosts(some); !reflect.DeepEqual(got, []string{"platinum.net.id", "www.platinum.net.id"}) {
		t.Errorf("hosts read back = %v", got)
	}

	off, _ := SetWAFBlock(some, false, nil)
	if off != on {
		t.Errorf("blocking off must return to the connected text:\n%s", off)
	}
	if _, err := SetWAFBlock(on, true, []string{"bad host"}); err == nil {
		t.Error("an invalid host must be refused")
	}
	// Removing the WAF also removes the deny line, since it is inside the block.
	if gone, _ := SetWAF(some, "https_in", false, wafFront, wafBackend); gone != wafBase {
		t.Errorf("disconnecting must leave no trace:\n%s", gone)
	}
}
