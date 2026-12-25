//go:build linux

package tcpmss

import (
	"net"

	"golang.org/x/sys/unix"
)

// TCPByteCounts reports received and peer-acknowledged bytes on a TCP socket,
// unwrapping layered wrappers that expose UnderlyingConn or NetConn.
func TCPByteCounts(c net.Conn) (uint64, uint64, bool) {
	tc := unwrapTCPConn(c)
	if tc == nil {
		return 0, 0, false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	var received, acked uint64
	var ierr error
	if err := raw.Control(func(fd uintptr) {
		var info *unix.TCPInfo
		info, ierr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if ierr == nil && info != nil {
			received, acked = info.Bytes_received, info.Bytes_acked
		}
	}); err != nil || ierr != nil {
		return 0, 0, false
	}
	return received, acked, true
}

func unwrapTCPConn(c net.Conn) *net.TCPConn {
	for c != nil {
		if tc, ok := c.(*net.TCPConn); ok {
			return tc
		}
		switch u := c.(type) {
		case interface{ UnderlyingConn() net.Conn }:
			next := u.UnderlyingConn()
			if next == c {
				return nil
			}
			c = next
		case interface{ NetConn() net.Conn }:
			next := u.NetConn()
			if next == c {
				return nil
			}
			c = next
		default:
			return nil
		}
	}
	return nil
}
