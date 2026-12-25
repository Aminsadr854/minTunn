//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package l4

import "net"

func socketClosed(net.Conn) bool { return false }
