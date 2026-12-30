package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"haproxy-gui/internal/vpn"
)

const (
	iface      = "wg0"
	socketPath = "/var/run/wireguard/" + iface + ".sock"
)

// uapi sends one operation to the running tunnel and returns its answer.
func uapi(request string) (string, error) {
	c, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		return "", errors.New("VPN tidak berjalan")
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, request+"\n"); err != nil {
		return "", err
	}
	var out strings.Builder
	for r := bufio.NewReader(c); ; {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if line == "\n" {
			break
		}
		out.WriteString(line)
	}
	if !strings.Contains(out.String(), "errno=0\n") {
		return "", fmt.Errorf("ditolak: %s", strings.TrimSpace(out.String()))
	}
	return out.String(), nil
}

func apply(config string) error {
	_, err := uapi("set=1\n" + config)
	return err
}

func get() (string, error) { return uapi("get=1\n") }

func ip(args ...string) error {
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return nil
}

// run is the tunnel. It returns when told to stop or when the device dies.
func run(path string) error {
	s, err := vpn.Load(path)
	if err != nil {
		return err
	}
	config, err := s.UAPI()
	if err != nil {
		return err
	}
	dev, listener, err := tunnel(iface)
	if err != nil {
		return err
	}
	defer dev.Close()
	defer listener.Close()
	if err := dev.IpcSet(config); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}
	// The VPN leads to this server only: never route on from it, even on a
	// host that already forwards.
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+iface+"/forwarding", []byte("0\n"), 0o644); err != nil {
		return fmt.Errorf("matikan penerusan: %w", err)
	}
	// The setting above is rewritten whenever net.ipv4.ip_forward changes, so a
	// routing rule holds the line too: what arrives on wg0 and is not for this
	// server is refused. Local delivery comes first (rule 0, table local).
	_ = ip("rule", "del", "pref", "100", "iif", iface) // left by a previous run
	if err := ip("rule", "add", "pref", "100", "iif", iface, "prohibit"); err != nil {
		return err
	}
	if err := ip("addr", "add", s.ServerIP()+"/24", "dev", iface); err != nil {
		return err
	}
	if err := ip("link", "set", iface, "up"); err != nil {
		return err
	}
	failed := make(chan error, 1)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				failed <- err
				return
			}
			go dev.IpcHandle(c)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-stop:
		return nil
	case <-dev.Wait():
		// An error exit, so systemd starts the tunnel again.
		return errors.New("perangkat " + iface + " tertutup")
	case err := <-failed:
		return err
	}
}
