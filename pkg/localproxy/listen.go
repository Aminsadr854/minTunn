package localproxy

import (
	"context"
	"log"
	"net"

	"mintunn/pkg/socks"
	"mintunn/pkg/tunlisten"
)

// listenUDP opens the UDP side of a SOCKS5 listener on the same address and
// port, where a forwarded port's UDP arrives too. Without it the proxy still
// serves TCP, and UDP ASSOCIATE falls back to a relay port per association.
// The caller must invoke runUDP and stopUDP synchronously inside the listener's
// run closure so socket close and Serve exit complete before rebinding.
func listenUDP(ctx context.Context, addr string) (*socks.SharedUDP, func(), func()) {
	pc, err := tunlisten.ListenPacket(ctx, addr)
	if err != nil {
		log.Printf("proxy UDP on %s: %v", addr, err)
		return nil, nil, nil
	}
	u := socks.NewSharedUDP(pc.(*net.UDPConn))
	stopUDP := func() { _ = pc.Close() }
	runUDP := func() {
		stop := context.AfterFunc(ctx, stopUDP)
		defer stop()
		defer pc.Close()
		u.Serve()
	}
	return u, runUDP, stopUDP
}

// tunnelIPs is every local tunnel IP of the tunnels in Dir.
func tunnelIPs() []string { return tunlisten.TunnelIPs(Dir) }

func (c Config) listenerHosts() []string {
	if c.EffectiveBindScope() == BindTunnel {
		return tunnelIPs()
	}
	return nil
}
