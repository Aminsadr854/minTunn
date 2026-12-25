// Package tcpmss clamps the TCP Maximum Segment Size on sockets whose path has
// a smaller MTU than 1500, avoiding IP fragmentation or blackholed PMTUD.
package tcpmss

import (
	"context"
	"net"
	"sync"
	"syscall"
)

// DefaultMSS is a conservative TCP MSS that fits inside PPPoE, tunnel, or
// middlebox-clamped paths without fragmentation.
const DefaultMSS = 1300

// TCPCongestion is the congestion control algorithm requested per socket on
// Linux so tunnels and speed tests use BBR regardless of the system default.
// Call SetTCPCongestion / GetTCPCongestion for concurrency-safe updates.
var TCPCongestion = "bbr"

var (
	congestionMu       sync.RWMutex
	congestionOverride string
	congestionSet      bool
)

// SetTCPCongestion safely updates the congestion control algorithm requested
// for subsequent sockets.
func SetTCPCongestion(algo string) {
	congestionMu.Lock()
	congestionOverride = algo
	congestionSet = true
	TCPCongestion = algo
	congestionMu.Unlock()
}

// GetTCPCongestion returns the configured congestion control algorithm safely.
func GetTCPCongestion() string {
	congestionMu.RLock()
	defer congestionMu.RUnlock()
	if congestionSet {
		return congestionOverride
	}
	return TCPCongestion
}

// Control is a net.Dialer / net.ListenConfig Control hook that sets TCP_MAXSEG
// and requests BBR congestion control on Linux (best effort).
func Control(_, _ string, c syscall.RawConn) error {
	algo := GetTCPCongestion()
	_ = c.Control(func(fd uintptr) {
		setMSS(fd, DefaultMSS)
		setCongestion(fd, algo)
	})
	return nil
}

// ControlBBR requests BBR congestion control on Linux without clamping MSS.
func ControlBBR(_, _ string, c syscall.RawConn) error {
	algo := GetTCPCongestion()
	_ = c.Control(func(fd uintptr) { setCongestion(fd, algo) })
	return nil
}

// ApplyBBR requests BBR congestion control on an existing TCP connection.
func ApplyBBR(conn net.Conn) {
	sc := unwrapSyscallConn(conn)
	if sc == nil {
		return
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return
	}
	algo := GetTCPCongestion()
	_ = rc.Control(func(fd uintptr) { setCongestion(fd, algo) })
}

func unwrapSyscallConn(c net.Conn) syscall.Conn {
	for c != nil {
		if sc, ok := c.(syscall.Conn); ok {
			return sc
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

// Listen opens a TCP listener with TCP_MAXSEG and BBR set so accepted sockets inherit them.
func Listen(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: Control}
	return lc.Listen(context.Background(), "tcp", addr)
}

// ListenBBR opens a TCP listener with BBR congestion control requested (best effort).
func ListenBBR(addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: ControlBBR}
	return lc.Listen(context.Background(), "tcp", addr)
}
