// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

package socks

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// Where the proxy may connect to.
//
// A proxy on a node's exit side is reached through a forwarded port, and a
// forwarded port on the Iran server is open to anyone who finds it: the tunnel
// token proves the two servers to each other, not the people using the ports.
// So whatever the proxy will connect to, it will connect to for strangers — and
// on the machine it runs on that includes its own loopback services (the
// panel, a debug endpoint) and the cloud provider's metadata address, which
// hand out what nobody outside was meant to see. Those are refused whatever
// the proxy's own authentication, checked against the address actually being
// connected to, after the name has been resolved, so a name that resolves to
// one of them is refused too.

// Target reports whether the proxy may connect to ip. A variable so a test,
// which has nothing but loopback to connect to, can widen it.
var Target = PublicOrPrivate

var (
	awsIPv6Metadata     = netip.MustParseAddr("fd00:ec2::254")
	alibabaIPv4Metadata = netip.MustParseAddr("100.100.100.200")
	ipv4LimitedBcast    = netip.MustParseAddr("255.255.255.255")
)

const localInterfaceCacheTTL = 5 * time.Second

var localInterfaceCache struct {
	mu      sync.RWMutex
	expires time.Time
	addrs   map[netip.Addr]struct{}
}

func isLocalInterfaceIP(addr netip.Addr) bool {
	now := time.Now()
	localInterfaceCache.mu.RLock()
	if now.Before(localInterfaceCache.expires) {
		_, ok := localInterfaceCache.addrs[addr]
		localInterfaceCache.mu.RUnlock()
		return ok
	}
	localInterfaceCache.mu.RUnlock()

	localInterfaceCache.mu.Lock()
	defer localInterfaceCache.mu.Unlock()
	now = time.Now()
	if now.Before(localInterfaceCache.expires) {
		_, ok := localInterfaceCache.addrs[addr]
		return ok
	}
	ifAddrs, err := net.InterfaceAddrs()
	if err == nil {
		m := make(map[netip.Addr]struct{}, len(ifAddrs))
		for _, a := range ifAddrs {
			var raw net.IP
			switch v := a.(type) {
			case *net.IPNet:
				raw = v.IP
			case *net.IPAddr:
				raw = v.IP
			}
			if parsed, ok := netip.AddrFromSlice(raw); ok {
				m[parsed.Unmap()] = struct{}{}
			}
		}
		localInterfaceCache.addrs = m
		localInterfaceCache.expires = now.Add(localInterfaceCacheTTL)
	}
	_, ok := localInterfaceCache.addrs[addr]
	return ok
}

// PublicOrPrivate refuses this machine's own addresses, broadcast/multicast,
// link-local ranges, and cloud metadata endpoints; anything else routable,
// public or private, is allowed.
func PublicOrPrivate(ip net.IP) bool {
	if len(ip) == 0 {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsInterfaceLocalMulticast() || addr.IsMulticast() {
		return false
	}
	if addr == ipv4LimitedBcast || addr == awsIPv6Metadata || addr == alibabaIPv4Metadata {
		return false
	}
	if isLocalInterfaceIP(addr) {
		return false
	}
	return true
}

// ErrRefusedTarget is a destination Target refused.
var ErrRefusedTarget = errors.New("socks: that destination is refused: it is this machine, or link-local")

// control refuses a connection whose resolved address Target does not allow.
func control(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return ErrRefusedTarget
	}
	if ip := net.ParseIP(host); ip == nil || !Target(ip) {
		return ErrRefusedTarget
	}
	return nil
}

// DialTarget connects to a proxy destination under Target.
func DialTarget(network, addr string, timeout time.Duration) (net.Conn, error) {
	return DialTargetContext(context.Background(), network, addr, timeout)
}

// DialTargetContext is DialTarget with cancellation from the proxy listener.
func DialTargetContext(ctx context.Context, network, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, Control: control}
	return d.DialContext(ctx, network, addr)
}
