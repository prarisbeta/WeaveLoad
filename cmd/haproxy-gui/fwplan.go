package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"haproxy-gui/internal/fwsync"
)

// defaultAllowFiles are the lists whose addresses the OS firewall must never
// drop: the HAProxy allowlist and the admin allowlist (GUI, stats, SSH).
const defaultAllowFiles = allowlistPath + ",/etc/haproxy/maps/admin_allow.lst"

// runFwPlan implements "haproxy-gui fwplan": it prints which blocked
// addresses may be dropped at the OS firewall, one "v4 <cidr>" or "v6 <cidr>"
// per line on stdout, and every refused entry as "skip <entry> <reason>" on
// stderr. It changes nothing. A blocklist that cannot be read is an error, so
// a script never mistakes it for "nothing is blocked".
func runFwPlan(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("fwplan", flag.ContinueOnError)
	fl.SetOutput(stderr)
	blocklist := fl.String("blocklist", blocklistPath, "HAProxy blocklist file")
	allow := fl.String("allow", defaultAllowFiles, "comma-separated allowlist files; a missing file is ignored")
	if err := fl.Parse(args); err != nil {
		return 2
	}

	blocked, err := readList(*blocklist)
	if err != nil {
		fmt.Fprintf(stderr, "fwplan: blocklist: %v\n", err)
		return 1
	}
	var allowed []string
	for _, path := range strings.Split(*allow, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		list, err := readList(path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			continue
		case err != nil:
			fmt.Fprintf(stderr, "fwplan: allowlist: %v\n", err)
			return 1
		}
		allowed = append(allowed, list...)
	}

	plan := fwsync.Plan(blocked, allowed)
	for _, p := range plan.V4 {
		fmt.Fprintf(stdout, "v4 %s\n", p)
	}
	for _, p := range plan.V6 {
		fmt.Fprintf(stdout, "v6 %s\n", p)
	}
	for _, s := range plan.Skipped {
		fmt.Fprintf(stderr, "skip %s %s\n", s.Entry, s.Reason)
	}
	return 0
}

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return fwsync.ParseList(f), nil
}
