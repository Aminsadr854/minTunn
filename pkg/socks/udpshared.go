package socks

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// SharedUDP relays every UDP ASSOCIATE of one listener through a single UDP
// socket bound to the listener's own address and port.
//
// A port forwarded through a tunnel reaches only that port: mintunn-kernel
// DNATs tcp and udp of the forwarded port and nothing else, so the relay port
// the kernel would pick per association is unreachable from behind the Iran
// server. The reply names 0.0.0.0 and this port, and clients send to the
// proxy's address on that port, which the forward carries.
//
// The client is told apart by address. Behind a forward every client shares
// the Iran server's tunnel IP, so a datagram from a new address is matched to
// the oldest unexpired association still waiting whose control connection came
// from the same IP (preferring any exact client-declared DST.PORT match).
type SharedUDP struct {
	conn   *net.UDPConn
	port   int
	limits *udpLimits

	mu       sync.Mutex
	pending  []*udpRelay
	byClient map[netip.AddrPort]*udpRelay
}

// NewSharedUDP takes over conn; Serve reads it until it is closed.
func NewSharedUDP(conn *net.UDPConn) *SharedUDP {
	return &SharedUDP{
		conn:     conn,
		port:     conn.LocalAddr().(*net.UDPAddr).Port,
		limits:   newUDPLimits(),
		byClient: map[netip.AddrPort]*udpRelay{},
	}
}

// Serve dispatches datagrams to their associations until the socket closes.
func (s *SharedUDP) Serve() {
	buf := make([]byte, 64*1024)
	var destination udpDestination
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		dst, data, hdr, ok := destination.parse(buf[:n])
		if !ok {
			continue
		}
		r := s.relayFor(from)
		if r == nil {
			continue // no association for this sender
		}
		r.forward(dst, data, hdr)
	}
}

func (s *SharedUDP) relayFor(from netip.AddrPort) *udpRelay {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r := s.byClient[from]; r != nil {
		return r
	}
	now := time.Now()
	fromIP := net.IP(from.Addr().AsSlice())
	fromPort := int(from.Port())

	// Prune expired pending associations first so stale entries cannot be
	// claimed after their claim timeout.
	kept := s.pending[:0]
	for _, r := range s.pending {
		if !r.claimDeadline.IsZero() && now.After(r.claimDeadline) {
			continue
		}
		kept = append(kept, r)
	}
	clear(s.pending[len(kept):])
	s.pending = kept

	matchIdx := -1
	for i, r := range s.pending {
		if !r.ctrlIP.Equal(fromIP) {
			continue
		}
		if len(r.expectIP) > 0 && !r.expectIP.Equal(fromIP) {
			continue
		}
		if r.expectPort > 0 {
			if r.expectPort == fromPort {
				matchIdx = i
				break
			}
			continue
		}
		if matchIdx == -1 {
			matchIdx = i
		}
	}
	if matchIdx < 0 {
		return nil
	}
	r := s.pending[matchIdx]
	s.pending = slices.Delete(s.pending, matchIdx, matchIdx+1)
	if r.claimTimer != nil {
		r.claimTimer.Stop()
	}
	r.setClient(net.UDPAddrFromAddrPort(from))
	s.byClient[from] = r
	return r
}

// associate answers a UDP ASSOCIATE on conn and keeps the association until
// conn closes or its pending claim timeout expires.
func (s *SharedUDP) associate(ctx context.Context, conn net.Conn, expectIP net.IP, expectPort int) {
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || len(peer.IP) == 0 {
		reply(conn, 0x01)
		return
	}
	if len(expectIP) > 0 && !expectIP.Equal(peer.IP) {
		reply(conn, 0x02)
		return
	}
	claimTimeout := getUDPPendingClaimTimeout()
	r := newUDPRelay(ctx, s.conn, peer.IP, expectIP, expectPort, s.limits)
	r.claimDeadline = time.Now().Add(claimTimeout)

	s.mu.Lock()
	s.pending = append(s.pending, r)
	r.claimTimer = time.AfterFunc(claimTimeout, func() {
		s.expirePending(r, conn)
	})
	s.mu.Unlock()
	defer s.forget(r)

	if _, err := conn.Write(udpBindReply(&net.UDPAddr{IP: net.IPv4zero, Port: s.port})); err != nil {
		return
	}
	watchUDPControl(conn, r) // the association ends with its control connection or idle timeout
}

func (s *SharedUDP) expirePending(r *udpRelay, conn net.Conn) {
	s.mu.Lock()
	removed := false
	for i, p := range s.pending {
		if p == r {
			s.pending = slices.Delete(s.pending, i, i+1)
			removed = true
			break
		}
	}
	s.mu.Unlock()
	if removed {
		_ = conn.Close()
	}
}

func (s *SharedUDP) forget(r *udpRelay) {
	s.mu.Lock()
	if r.claimTimer != nil {
		r.claimTimer.Stop()
	}
	for i, p := range s.pending {
		if p == r {
			s.pending = slices.Delete(s.pending, i, i+1)
			break
		}
	}
	for k, v := range s.byClient {
		if v == r {
			delete(s.byClient, k)
		}
	}
	s.mu.Unlock()
	r.closeAll()
}
