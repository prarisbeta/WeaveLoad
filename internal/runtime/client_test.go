package runtime

import (
	"bufio"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSocket starts a Unix listener that hands each accepted connection's
// first line to handler and writes back whatever handler returns, then
// closes the connection (mirrors HAProxy's one-shot Runtime API socket).
func fakeSocket(t *testing.T, handler func(cmd string) string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "haproxy.sock")

	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { l.Close() })

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				cmd := strings.TrimRight(line, "\r\n")
				_, _ = conn.Write([]byte(handler(cmd)))
			}()
		}
	}()

	return path
}

func TestShowStat_ReturnsRawBody(t *testing.T) {
	sock := fakeSocket(t, func(cmd string) string {
		if cmd != "show stat" {
			t.Errorf("unexpected command: %q", cmd)
		}
		return "# pxname,svname,...\nhttp_oms,node1,...\n"
	})
	c := New(sock)
	c.Timeout = time.Second

	out, err := c.ShowStat()
	if err != nil {
		t.Fatalf("ShowStat: %v", err)
	}
	if !strings.Contains(out, "http_oms,node1") {
		t.Errorf("unexpected body: %q", out)
	}
}

func TestSetServerState_SendsExactCommand(t *testing.T) {
	var got string
	sock := fakeSocket(t, func(cmd string) string {
		got = cmd
		return "" // empty body = success
	})
	c := New(sock)
	c.Timeout = time.Second

	if err := c.SetServerState("http_oms", "node1", StateDrain); err != nil {
		t.Fatalf("SetServerState: %v", err)
	}
	want := "set server http_oms/node1 state drain"
	if got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
}

func TestSetServerState_RejectsBadState(t *testing.T) {
	sock := fakeSocket(t, func(string) string { return "" })
	c := New(sock)

	if err := c.SetServerState("http_oms", "node1", "banana"); err == nil {
		t.Fatal("expected error for invalid state, got nil")
	}
}

func TestSetServerState_ErrorReplyBecomesGoError(t *testing.T) {
	sock := fakeSocket(t, func(string) string {
		return "No such server.\n"
	})
	c := New(sock)
	c.Timeout = time.Second

	err := c.SetServerState("http_oms", "ghost", StateReady)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if !strings.Contains(err.Error(), "No such server") {
		t.Errorf("error = %v, want to contain haproxy reply", err)
	}
}

// --- injection safety: these are the load-bearing tests for this package ---

func TestSetServerState_RejectsInjectionInBackendName(t *testing.T) {
	sock := fakeSocket(t, func(cmd string) string {
		t.Errorf("socket should never be contacted, got command: %q", cmd)
		return ""
	})
	c := New(sock)

	malicious := "http_oms\nset server other/node1 state maint"
	err := c.SetServerState(malicious, "node1", StateMaint)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var badName *ErrInvalidName
	if !errorsAs(err, &badName) {
		t.Errorf("error = %v, want *ErrInvalidName", err)
	}
}

func TestSetServerState_RejectsInjectionInServerName(t *testing.T) {
	c := New(fakeSocket(t, func(cmd string) string {
		t.Errorf("socket should never be contacted, got command: %q", cmd)
		return ""
	}))

	err := c.SetServerState("http_oms", "node1; set server http_oms/node2 state maint", StateMaint)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestValidName(t *testing.T) {
	cases := map[string]bool{
		"http_oms":              true,
		"node01":                true,
		"cdn.cni.net.id":        true,
		"a-b_c.d":               true,
		"":                      false,
		"has space":             false,
		"newline\nhere":         false,
		"semi;colon":            false,
		strings.Repeat("a", 65): false,
		strings.Repeat("a", 64): true,
	}
	for in, want := range cases {
		if got := ValidName(in); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSetServerWeight_RejectsBadWeight(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "" }))
	for _, bad := range []string{"abc", "-1", "1000", "50%%", "50; drop"} {
		if err := c.SetServerWeight("http_oms", "node1", bad); err == nil {
			t.Errorf("weight %q: expected error, got nil", bad)
		}
	}
}

func TestAddMapEntry_RejectsWhitespaceInValue(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "" }))
	err := c.AddMapEntry("/etc/haproxy/maps/hosts_http.map", "evil.example.com", "http_oms extra")
	if err == nil {
		t.Fatal("expected error for value containing whitespace")
	}
}

func TestSetMapEntry_SendsExactCommand(t *testing.T) {
	var got string
	c := New(fakeSocket(t, func(cmd string) string {
		got = cmd
		return ""
	}))
	if err := c.SetMapEntry("/etc/haproxy/maps/hosts_http.map", "app.example.id", "http_new"); err != nil {
		t.Fatalf("SetMapEntry: %v", err)
	}
	want := "set map /etc/haproxy/maps/hosts_http.map app.example.id http_new"
	if got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
}

func TestSetMapEntry_RejectsWhitespaceInValue(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "" }))
	err := c.SetMapEntry("/etc/haproxy/maps/hosts_http.map", "app.example.id", "http new")
	if err == nil {
		t.Fatal("expected error for value containing whitespace")
	}
}

func TestSetMapEntry_ErrorReplyBecomesGoError(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "No such entry.\n" }))
	err := c.SetMapEntry("/etc/haproxy/maps/hosts_http.map", "ghost.example.id", "http_new")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestDelMapEntry_SendsExactCommand(t *testing.T) {
	var got string
	c := New(fakeSocket(t, func(cmd string) string {
		got = cmd
		return ""
	}))
	if err := c.DelMapEntry("/etc/haproxy/maps/hosts_http.map", "old.example.com"); err != nil {
		t.Fatalf("DelMapEntry: %v", err)
	}
	want := "del map /etc/haproxy/maps/hosts_http.map old.example.com"
	if got != want {
		t.Errorf("command = %q, want %q", got, want)
	}
}

func TestDelMapEntry_RejectsWhitespaceInKey(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "" }))
	err := c.DelMapEntry("/etc/haproxy/maps/hosts_http.map", "evil key")
	if err == nil {
		t.Fatal("expected error for key containing whitespace")
	}
}

func TestDelMapEntry_ErrorReplyBecomesGoError(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "No such entry.\n" }))
	err := c.DelMapEntry("/etc/haproxy/maps/hosts_http.map", "ghost.example.com")
	if err == nil {
		t.Fatal("expected error, got nil")
	}
}

func TestACLEntry_SendsAclCommandsNotMapCommands(t *testing.T) {
	var got []string
	c := New(fakeSocket(t, func(cmd string) string {
		got = append(got, cmd)
		return ""
	}))
	const f = "/etc/haproxy/maps/blocklist_ip.lst"
	if err := c.AddACLEntry(f, "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	if err := c.DelACLEntry(f, "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	want := []string{"add acl " + f + " 1.2.3.4", "del acl " + f + " 1.2.3.4"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("commands = %q, want %q", got, want)
	}
}

func TestACLEntry_RejectsBadArguments(t *testing.T) {
	c := New(fakeSocket(t, func(string) string { return "" }))
	for _, v := range []string{"", "a b", "a\nb"} {
		if err := c.AddACLEntry("/etc/x.lst", v); err == nil {
			t.Errorf("AddACLEntry value %q accepted", v)
		}
	}
	if err := c.DelACLEntry("relative.lst", "1.2.3.4"); err == nil {
		t.Error("relative path accepted")
	}
}

// errorsAs avoids importing "errors" just for one helper in tests.
func errorsAs(err error, target **ErrInvalidName) bool {
	e, ok := err.(*ErrInvalidName)
	if ok {
		*target = e
	}
	return ok
}

func TestMatchACL(t *testing.T) {
	const f = "/etc/haproxy/maps/blocklist_ip.lst"
	const yes = `type=ip, case=sensitive, match=yes, idx=tree, pattern="1.2.3.4"`
	const no = `type=ip, case=sensitive, match=no`
	cases := []struct {
		name, reply string
		want, fails bool
	}{
		{"match", yes + "\n", true, false},
		{"no match", no + "\n", false, false},
		{"second expression matches", no + "\n" + yes + "\n", true, false},
		{"unknown list", "Unknown ACL identifier. Please use #<id> or <file>.\n", false, true},
		{"empty answer", "", false, true},
	}
	for _, c := range cases {
		var got string
		cl := New(fakeSocket(t, func(cmd string) string { got = cmd; return c.reply }))
		m, err := cl.MatchACL(f, "1.2.3.4")
		if m != c.want || (err != nil) != c.fails {
			t.Errorf("%s: match=%v err=%v", c.name, m, err)
		}
		if got != "get acl "+f+" 1.2.3.4" {
			t.Errorf("%s: command %q", c.name, got)
		}
	}
	if _, err := New("/none").MatchACL(f, "a b"); err == nil {
		t.Error("value with a space accepted")
	}
}

// An IPv4 client sits in a "type ipv6" table as ::ffff:a.b.c.d; HAProxy 2.8
// rejects the plain form there.
func TestClearTable_RetriesMappedKey(t *testing.T) {
	var got []string
	c := New(fakeSocket(t, func(cmd string) string {
		got = append(got, cmd)
		if strings.HasSuffix(cmd, "key 203.0.113.5") {
			return "Invalid key\n"
		}
		return ""
	}))
	if err := c.ClearTable("web", "203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1] != "clear table web key ::ffff:203.0.113.5" {
		t.Fatalf("commands = %q", got)
	}
}

func TestShowCache(t *testing.T) {
	sock := fakeSocket(t, func(cmd string) string {
		if cmd != "show cache" {
			t.Errorf("unexpected command: %q", cmd)
		}
		return "0x7f9f: gui_https_oms (shctx:0x7f9f, available blocks:16384)\n" +
			"0x7f9f0c8 hash:2472264982 vary:0x0000000000000000 size:284 (1 blocks), refcount:0, expire:3598\n" +
			"0x7f9f4f8 hash:4035320078 vary:0x0000000000000000000000000000000000000000 size:5000 (5 blocks), refcount:0, expire:10\n" +
			"0x7f9f4f9 hash:1 vary:0x0 size:900 (1 blocks), refcount:0, expire:-3\n" +
			"0x703e: gui_http_oms (shctx:0x703e, available blocks:8192)\n\n"
	})
	got, err := New(sock).ShowCache()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["gui_https_oms"] != (CacheUse{Objects: 2, Bytes: 6 * 1024}) || got["gui_http_oms"] != (CacheUse{}) {
		t.Errorf("got %+v", got)
	}
}
