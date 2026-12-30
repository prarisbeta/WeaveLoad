// konsolgw-vpnd is the admin VPN: "run" is the tunnel itself, the other
// commands manage its devices. The GUI reaches "add", "remove" and "status"
// through sudo, so their arguments are checked here.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"haproxy-gui/internal/vpn"
)

const statePath = "/etc/haproxy-gui/vpn/state.json"

const usage = "usage: konsolgw-vpnd run | init <jaringan/24> <ip-publik> | add <nama> <kunci-publik> <email> | remove <nama> | status"

func main() {
	var err error
	if len(os.Args) == 2 && os.Args[1] == "run" {
		err = run(statePath)
	} else {
		err = command(os.Args[1:], statePath, apply, get, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// command runs one management command. apply configures the running tunnel
// and get reads it back.
func command(args []string, path string, apply func(string) error, get func() (string, error), out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch cmd, rest := args[0], args[1:]; {
	case cmd == "init" && len(rest) == 2:
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s sudah ada, tidak diganti", path)
		}
		s, err := vpn.NewState(rest[0], rest[1])
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		return s.Save(path)

	case cmd == "add" && len(rest) == 3:
		if strings.ContainsFunc(rest[2], unicode.IsControl) || len(rest[2]) > 254 {
			return errors.New("email tidak sah")
		}
		return change(path, apply, vpn.AddUAPI, out, func(s vpn.State) (vpn.State, vpn.Peer, error) {
			return s.Add(rest[0], rest[1], rest[2], time.Now())
		})

	case cmd == "remove" && len(rest) == 1:
		return change(path, apply, vpn.RemoveUAPI, out, func(s vpn.State) (vpn.State, vpn.Peer, error) {
			return s.Remove(rest[0])
		})

	case cmd == "status" && len(rest) == 0:
		s, err := vpn.Load(path)
		if err != nil {
			return err
		}
		pub, err := vpn.PublicKey(s.PrivateKey)
		if err != nil {
			return err
		}
		st := vpn.Status{ServerPublicKey: pub, Endpoint: s.Endpoint, Port: s.ListenPort, ServerIP: s.ServerIP()}
		live := map[string]vpn.PeerStatus{}
		if text, err := get(); err == nil {
			st.Running, live = true, vpn.ParseStatus(text)
		}
		for _, p := range s.Peers {
			st.Peers = append(st.Peers, vpn.DeviceStatus{Peer: p, PeerStatus: live[p.PublicKey]})
		}
		return json.NewEncoder(out).Encode(st)
	}
	return errors.New(usage)
}

// change edits the state and the running tunnel together: when the tunnel
// refuses, nothing is written, so a revoke never only looks done.
func change(path string, apply func(string) error, delta func(vpn.Peer) (string, error), out io.Writer, edit func(vpn.State) (vpn.State, vpn.Peer, error)) error {
	var peer vpn.Peer
	_, err := vpn.Update(path, func(s vpn.State) (vpn.State, error) {
		next, p, err := edit(s)
		if err != nil {
			return s, err
		}
		text, err := delta(p)
		if err != nil {
			return s, err
		}
		if err := apply(text); err != nil {
			return s, fmt.Errorf("layanan VPN tidak menerima perubahan: %w", err)
		}
		peer = p
		return next, nil
	})
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(peer)
}
