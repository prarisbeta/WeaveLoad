// Package blockproof answers whether an address on the blocklist is really
// refused. It asks the running HAProxy, through a private listener that lets
// the caller name the source address, so the rules that judge the request are
// the production rules.
package blockproof

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

const (
	probeHost    = "gui-probe.invalid"
	probeTimeout = 2 * time.Second
)

// Send makes one request through the probe socket as if it came from src and
// returns the status HAProxy answered. A valid cfIP makes it a visitor behind
// Cloudflare: src is then the Cloudflare address and cfIP the visitor.
func Send(ctx context.Context, socket string, src, cfIP netip.Addr) (int, error) {
	proxy, err := proxyLine(src)
	if err != nil {
		return 0, err
	}
	request := proxy + "GET / HTTP/1.1\r\nHost: " + probeHost + "\r\nConnection: close\r\n"
	if cfIP != (netip.Addr{}) {
		if cfIP.Zone() != "" {
			return 0, fmt.Errorf("invalid visitor address %s", cfIP)
		}
		request += "CF-Connecting-IP: " + cfIP.Unmap().String() + "\r\n"
	}
	request += "\r\n"

	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write([]byte(request)); err != nil {
		return 0, fmt.Errorf("send probe: %w", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, fmt.Errorf("read probe answer: %w", err)
	}
	res.Body.Close()
	return res.StatusCode, nil
}

// proxyLine is the PROXY protocol v1 header naming src. The addresses come
// from netip, so nothing a caller supplies can add a line of its own.
func proxyLine(src netip.Addr) (string, error) {
	src = src.Unmap()
	switch {
	case !src.IsValid() || src.Zone() != "":
		return "", fmt.Errorf("invalid source address %s", src)
	case src.Is4():
		return "PROXY TCP4 " + src.String() + " 127.0.0.1 40000 80\r\n", nil
	}
	return "PROXY TCP6 " + src.String() + " ::1 40000 80\r\n", nil
}
