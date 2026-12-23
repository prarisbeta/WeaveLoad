package main

import (
	"context"
	"log"
	"os"
	"strings"

	"haproxy-gui/internal/blocked"
	"haproxy-gui/internal/web"
)

// firewallSyncScript is the helper that also drops blocked addresses in the
// host firewall, before they reach HAProxy.
const firewallSyncScript = "/usr/local/sbin/haproxy-gui-fwsync"

func firewallSyncInstalled() bool {
	_, err := os.Stat(firewallSyncScript)
	return err == nil
}

// blocklistTargets reads the addresses on the blocklist. A missing file is an
// empty list.
func blocklistTargets() ([]string, error) {
	lines, err := blocked.FileBlocklist{Path: blocklistPath}.Lines()
	if err != nil {
		return nil, err
	}
	return blocked.ParseBlocklist(strings.Join(lines, "\n")), nil
}

// proveAll tests the blocklist once, for use right after the test is installed.
func proveAll(p web.BlockProver) {
	if _, err := p.Round(context.Background(), 200); err != nil {
		log.Printf("block test: %v", err)
	}
}
