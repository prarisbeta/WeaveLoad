package blockproof

import (
	"strings"
	"testing"
)

func TestKeyAndAddrs(t *testing.T) {
	cases := []struct{ raw, key, addrs string }{
		{"1.2.3.4", "1.2.3.4", "1.2.3.4"},
		{" ::ffff:1.2.3.4 ", "1.2.3.4", "1.2.3.4"},
		{"1.2.3.4/32", "1.2.3.4", "1.2.3.4"},
		{"2001:db8::1/128", "2001:db8::1", "2001:db8::1"},
		{"10.1.2.3/24", "10.1.2.0/24", "10.1.2.0 10.1.2.255"},
		{"2001:db8::/126", "2001:db8::/126", "2001:db8:: 2001:db8::3"},
		{"0.0.0.0/0", "0.0.0.0/0", "0.0.0.0 255.255.255.255"},
	}
	for _, c := range cases {
		key, err := Key(c.raw)
		if err != nil || key != c.key {
			t.Errorf("Key(%q) = %q, %v; want %q", c.raw, key, err, c.key)
			continue
		}
		list, err := Addrs(key)
		if err != nil {
			t.Errorf("Addrs(%q): %v", key, err)
		}
		var got []string
		for _, a := range list {
			got = append(got, a.String())
		}
		if s := strings.Join(got, " "); s != c.addrs {
			t.Errorf("Addrs(%q) = %q, want %q", key, s, c.addrs)
		}
	}
	for _, bad := range []string{"", "abc", "1.2.3.4\r\nX: y", "1.2.3.4/33", "fe80::1%eth0", "1.2.3"} {
		if k, err := Key(bad); err == nil {
			t.Errorf("Key(%q) = %q, want an error", bad, k)
		}
		if _, err := Addrs(bad); err == nil {
			t.Errorf("Addrs(%q) accepted", bad)
		}
	}
}
