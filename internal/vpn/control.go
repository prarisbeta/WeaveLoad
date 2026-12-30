package vpn

import (
	"bytes"
	"encoding/json"
	"errors"
	"os/exec"
	"strings"
)

// Control runs the root helper (/usr/local/sbin/haproxy-gui-vpn), which checks
// every argument again: the web process is not trusted with the state file.
type Control struct {
	Script  string
	SudoBin string // prepended when set; tests leave it empty
}

func (c Control) run(out any, args ...string) error {
	args = append([]string{c.Script}, args...)
	if c.SudoBin != "" {
		args = append([]string{c.SudoBin, "-n"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return json.Unmarshal(stdout.Bytes(), out)
}

// Status lists the devices and their live figures.
func (c Control) Status() (s Status, err error) {
	err = c.run(&s, "status")
	return s, err
}

// Add lets a device in and returns it with the address it was given.
func (c Control) Add(name, publicKey, by string) (p Peer, err error) {
	err = c.run(&p, "add", name, publicKey, by)
	return p, err
}

// Remove revokes a device at once.
func (c Control) Remove(name string) error {
	return c.run(&Peer{}, "remove", name)
}
