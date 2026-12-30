package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"haproxy-gui/internal/vpn"
)

type fakeDevice struct {
	applied string
	down    bool
}

func (d *fakeDevice) apply(u string) error {
	if d.down {
		return errors.New("mati")
	}
	d.applied = u
	return nil
}

func (d *fakeDevice) get() (string, error) {
	if d.down {
		return "", errors.New("mati")
	}
	return "errno=0\n", nil
}

func run1(d *fakeDevice, path string, args ...string) (string, error) {
	var out strings.Builder
	err := command(args, path, d.apply, d.get, &out)
	return out.String(), err
}

func initState(t *testing.T) (*fakeDevice, string) {
	t.Helper()
	d, path := &fakeDevice{}, filepath.Join(t.TempDir(), "state.json")
	if _, err := run1(d, path, "init", "10.77.1.0/24", "103.31.159.8"); err != nil {
		t.Fatal(err)
	}
	return d, path
}

func pub(t *testing.T) string {
	t.Helper()
	_, p, err := vpn.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInit_RefusesExisting(t *testing.T) {
	d, path := initState(t)
	before, _ := os.ReadFile(path)
	if _, err := run1(d, path, "init", "10.77.1.0/24", "103.31.159.8"); err == nil {
		t.Fatal("second init accepted")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("server key replaced")
	}
}

func TestAddRemove_PushToDevice(t *testing.T) {
	d, path := initState(t)
	out, err := run1(d, path, "add", "laptop", pub(t), "a@b.id")
	var p vpn.Peer
	if err != nil || json.Unmarshal([]byte(out), &p) != nil || p.IP != "10.77.1.2" || !strings.Contains(d.applied, "allowed_ip=10.77.1.2/32") {
		t.Fatalf("%v %q applied=%q", err, out, d.applied)
	}
	onlyOne := func() {
		t.Helper()
		// replace_peers or listen_port would drop every other admin's session.
		for _, bad := range []string{"replace_peers", "listen_port", "private_key"} {
			if strings.Contains(d.applied, bad) {
				t.Errorf("change resets the tunnel: %q", d.applied)
			}
		}
	}
	onlyOne()
	_, err = run1(d, path, "remove", "laptop")
	onlyOne()
	if err != nil || !strings.Contains(d.applied, "remove=true") || strings.Contains(d.applied, "allowed_ip=") {
		t.Errorf("%v applied=%q", err, d.applied)
	}
}

func TestBadArgs_LeaveStateUntouched(t *testing.T) {
	d, path := initState(t)
	before, _ := os.ReadFile(path)
	for _, args := range [][]string{
		{}, {"rm", "-rf"}, {"add"}, {"add", "a b", pub(t), "x"}, {"add", "laptop", "abc", "x"},
		{"add", "laptop", pub(t), "x\ny"}, {"remove", "nope"}, {"status", "extra"},
	} {
		if _, err := run1(d, path, args...); err == nil {
			t.Errorf("%q accepted", args)
		}
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) || d.applied != "" {
		t.Errorf("changed: applied=%q", d.applied)
	}
}

// A change the running tunnel does not take is not recorded either.
func TestAdd_DeviceDownKeepsState(t *testing.T) {
	d, path := initState(t)
	before, _ := os.ReadFile(path)
	d.down = true
	if _, err := run1(d, path, "add", "laptop", pub(t), "a@b.id"); err == nil {
		t.Fatal("want an error")
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("state written although the tunnel refused it")
	}
}

func TestStatus(t *testing.T) {
	d, path := initState(t)
	s, err := vpn.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	out, err := run1(d, path, "status")
	var st vpn.Status
	if err != nil || json.Unmarshal([]byte(out), &st) != nil || !st.Running || st.ServerIP != "10.77.1.1" || strings.Contains(out, s.PrivateKey) {
		t.Fatalf("%v %s", err, out)
	}
	d.down = true
	out, err = run1(d, path, "status")
	if err != nil || json.Unmarshal([]byte(out), &st) != nil || st.Running {
		t.Errorf("%v %s", err, out)
	}
	_ = io.Discard
}
