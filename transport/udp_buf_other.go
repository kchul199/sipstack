//go:build !linux

package transport

import "net"

func recvBuffer(*net.UDPConn) int { return 0 }
