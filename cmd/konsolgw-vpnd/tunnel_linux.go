package main

import (
	"net"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/ipc"
	"golang.zx2c4.com/wireguard/tun"
)

// tunnel creates the interface and the socket the other commands talk to.
func tunnel(name string) (*device.Device, net.Listener, error) {
	t, err := tun.CreateTUN(name, device.DefaultMTU)
	if err != nil {
		return nil, nil, err
	}
	dev := device.NewDevice(t, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, name+": "))
	file, err := ipc.UAPIOpen(name)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	listener, err := ipc.UAPIListen(name, file)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}
	return dev, listener, nil
}
