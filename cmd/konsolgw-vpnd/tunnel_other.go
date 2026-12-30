//go:build !linux

package main

import (
	"errors"
	"net"

	"golang.zx2c4.com/wireguard/device"
)

func tunnel(string) (*device.Device, net.Listener, error) {
	return nil, nil, errors.New("konsolgw-vpnd hanya berjalan di Linux")
}
