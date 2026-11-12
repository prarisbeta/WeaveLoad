package waf

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
)

// Engine is the agent's rule engine setting.
type Engine string

const (
	EngineDetect Engine = "DetectionOnly" // rules run and are logged, nothing is interrupted
	EngineBlock  Engine = "On"            // the agent may interrupt a request
)

// Control runs the root helper (deploy/haproxy-gui-waf.sh) for what a web
// process cannot do: write the SPOE file HAProxy reads, change the agent's
// engine, and restart the agent. Sub-commands are fixed and Engine is one of
// two constants, so nothing a user typed reaches the helper.
type Control struct {
	Script  string // e.g. /usr/local/sbin/haproxy-gui-waf
	SudoBin string // prepended when set; tests leave it empty
}

// DefaultControl is the usual install.
func DefaultControl() *Control {
	return &Control{Script: "/usr/local/sbin/haproxy-gui-waf", SudoBin: "sudo"}
}

// Result is what a helper run printed and whether it succeeded.
type Result struct {
	OK     bool
	Output string
}

// WriteSPOE writes the SPOE file HAProxy's filter reads.
func (c *Control) WriteSPOE() (Result, error) { return c.run("write-spoe") }

// SetEngine switches the agent between detection and blocking and restarts it;
// the helper restores the old setting if the agent does not come back.
func (c *Control) SetEngine(e Engine) (Result, error) {
	if e != EngineDetect && e != EngineBlock {
		return Result{}, fmt.Errorf("unknown engine %q", e)
	}
	return c.run("set-engine", string(e))
}

// Restart restarts the agent.
func (c *Control) Restart() (Result, error) { return c.run("restart") }

func (c *Control) run(args ...string) (Result, error) {
	var cmd *exec.Cmd
	if c.SudoBin != "" {
		cmd = exec.Command(c.SudoBin, append([]string{"-n", c.Script}, args...)...)
	} else {
		cmd = exec.Command(c.Script, args...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return Result{OK: false, Output: string(out)}, nil
		}
		return Result{}, fmt.Errorf("run %s: %w", filepath.Base(c.Script), err)
	}
	return Result{OK: true, Output: string(out)}, nil
}
