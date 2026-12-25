// Ported from BackPack by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE.

package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// SOCKS5 UDP ASSOCIATE (RFC 1928), the direct-relay form.
//
// The pattern borrows from paqet's associate handler, but where paqet forwarded
// each datagram back through its own tunnel, this node is the exit: it sends the
// datagram straight to its destination and relays the reply. That is what makes
// the built-in SOCKS5 proxy usable for UDP — DNS, QUIC, WireGuard, game traffic
// — not just TCP CONNECT.
//
// A UDP datagram from the client is wrapped:
//
//	+-----+------+------+----------+----------+----------+
//	| RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//	+-----+------+------+----------+----------+----------+
//	|  2  |  1   |  1   | variable |    2     | variable |
//
// FRAG is not supported (fragmented datagrams are dropped), which every real
// client avoids anyway.

// udpIdle is how long an idle outbound flow is kept before being reclaimed.
var (
	udpIdleNanos                atomic.Int64
	udpControlIdleNanos         atomic.Int64
	udpPendingClaimTimeoutNanos atomic.Int64
	udpDialTimeoutNanos         atomic.Int64
)

func init() {
	udpIdleNanos.Store(int64(60 * time.Second))
	udpControlIdleNanos.Store(int64(5 * time.Minute))
	udpPendingClaimTimeoutNanos.Store(int64(10 * time.Second))
	udpDialTimeoutNanos.Store(int64(3 * time.Second))
}

func getUDPIdle() time.Duration        { return time.Duration(udpIdleNanos.Load()) }
func getUDPControlIdle() time.Duration { return time.Duration(udpControlIdleNanos.Load()) }
func getUDPPendingClaimTimeout() time.Duration {
	return time.Duration(udpPendingClaimTimeoutNanos.Load())
}
func getUDPDialTimeout() time.Duration { return time.Duration(udpDialTimeoutNanos.Load()) }

const (
	maxUDPFlowsPerAssociation        = 128
	maxUDPAssociationsPerListener    = 256
	maxUDPOutboundFlowsPerListener   = 512
	maxPendingUDPDialsPerAssociation = 16
	maxPendingUDPPacketsPerFlow      = 4
)

// udpLimits scopes association and outbound-flow quotas to a single listener so
// one proxy listener cannot starve another.
type udpLimits struct {
	associations  chan struct{}
	outboundFlows chan struct{}
}

func newUDPLimits() *udpLimits {
	return &udpLimits{
		associations:  make(chan struct{}, maxUDPAssociationsPerListener),
		outboundFlows: make(chan struct{}, maxUDPOutboundFlowsPerListener),
	}
}

// watchUDPControl keeps the UDP association alive while its TCP control
// connection stays open and traffic continues, enabling TCP keepalives and
// bounding silently orphaned control connections.
func watchUDPControl(conn net.Conn, r *udpRelay) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
	var buf [64]byte
	for {
		ctrlIdle := getUDPControlIdle()
		checkEvery := min(30*time.Second, max(ctrlIdle/2, 10*time.Millisecond))
		_ = conn.SetReadDeadline(time.Now().Add(checkEvery))
		_, err := conn.Read(buf[:])
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			last := time.Unix(0, r.lastActivity.Load())
			if time.Since(last) >= ctrlIdle {
				return
			}
			continue
		}
		return
	}
}

// handleUDPAssociate opens a relay socket, tells the client where to send, and
// relays until the control connection (conn) closes.
func handleUDPAssociate(ctx context.Context, conn net.Conn, expectIP net.IP, expectPort int, limits *udpLimits) {
	// Bind the relay on the same IP the control connection arrived on (loopback
	// for the built-in proxy), port chosen by the kernel.
	peer, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok || len(peer.IP) == 0 {
		reply(conn, 0x01)
		return
	}
	if len(expectIP) > 0 && !expectIP.Equal(peer.IP) {
		reply(conn, 0x02)
		return
	}
	localIP := net.IPv4zero
	if la, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		localIP = la.IP
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		reply(conn, 0x01)
		return
	}
	defer relay.Close()

	bound := relay.LocalAddr().(*net.UDPAddr)
	// Reply: success + the address the client must send its datagrams to.
	if _, err := conn.Write(udpBindReply(bound)); err != nil {
		return
	}

	r := newUDPRelay(ctx, relay, peer.IP, expectIP, expectPort, limits)
	defer r.closeAll()

	// The UDP association lives only as long as its TCP control connection: when
	// the client closes it (or it drops/times out), tear the relay down.
	go func() {
		watchUDPControl(conn, r)
		relay.Close()
	}()

	r.serve()
}

// udpBindReply builds the SOCKS5 reply naming the relay's bound address.
func udpBindReply(a *net.UDPAddr) []byte {
	out := []byte{ver5, repOK, 0x00}
	if ip4 := a.IP.To4(); ip4 != nil {
		out = append(out, atypIPv4)
		out = append(out, ip4...)
	} else {
		out = append(out, atypIPv6)
		out = append(out, a.IP.To16()...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(a.Port))
	return append(out, p[:]...)
}

type pendingUDPFlow struct {
	packets [][]byte
	header  []byte
}

// udpRelay is one UDP ASSOCIATE session: the client-facing socket plus one
// outbound socket per destination, so replies find their way back.
type udpRelay struct {
	relay      *net.UDPConn
	client     *net.UDPAddr // learned from the first datagram; guarded by mu
	ctrlIP     net.IP       // where the control connection came from
	expectIP   net.IP       // non-zero client-declared DST.ADDR, if any
	expectPort int          // non-zero client-declared DST.PORT, if any
	limits     *udpLimits

	claimDeadline time.Time
	claimTimer    *time.Timer

	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	lastActivity atomic.Int64

	mu      sync.Mutex
	flows   map[string]*udpFlow        // keyed by destination
	pending map[string]*pendingUDPFlow // in-flight async resolve/dial per destination
	closed  bool                       // control connection has ended
}

func newUDPRelay(parent context.Context, relay *net.UDPConn, ctrlIP, expectIP net.IP, expectPort int, limits *udpLimits) *udpRelay {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	r := &udpRelay{
		relay:      relay,
		ctrlIP:     ctrlIP,
		expectIP:   expectIP,
		expectPort: expectPort,
		limits:     limits,
		ctx:        ctx,
		cancel:     cancel,
		flows:      map[string]*udpFlow{},
		pending:    map[string]*pendingUDPFlow{},
	}
	r.lastActivity.Store(time.Now().UnixNano())
	return r
}

type udpFlow struct {
	out        *net.UDPConn
	header     []byte // SOCKS5 UDP header for replies from this destination
	writeMu    sync.Mutex
	lastActive atomic.Int64
}

func (f *udpFlow) write(data []byte) {
	f.lastActive.Store(time.Now().UnixNano())
	f.writeMu.Lock()
	_ = f.out.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = f.out.Write(data)
	_ = f.out.SetWriteDeadline(time.Time{})
	f.writeMu.Unlock()
}

func (r *udpRelay) acquireOutboundSlot() bool {
	if r.limits == nil {
		return true
	}
	select {
	case r.limits.outboundFlows <- struct{}{}:
		return true
	default:
		return false
	}
}

func (r *udpRelay) releaseOutboundSlot() {
	if r.limits == nil {
		return
	}
	<-r.limits.outboundFlows
}

func (r *udpRelay) serve() {
	buf := make([]byte, 64*1024)
	var destination udpDestination
	for {
		n, from, err := r.relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		dst, data, hdr, ok := destination.parse(buf[:n])
		if !ok || !r.acceptClient(from) {
			continue
		}
		r.forward(dst, data, hdr)
	}
}

// forward sends data to dst, resolving and dialing new destinations
// asynchronously so the UDP receive loop never head-of-line blocks on DNS.
func (r *udpRelay) forward(dst string, data, header []byte) {
	r.lastActivity.Store(time.Now().UnixNano())

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	if f := r.flows[dst]; f != nil {
		r.mu.Unlock()
		f.write(data)
		return
	}
	if pf := r.pending[dst]; pf != nil {
		if len(pf.packets) < maxPendingUDPPacketsPerFlow {
			pf.packets = append(pf.packets, bytes.Clone(data))
		}
		r.mu.Unlock()
		return
	}
	if len(r.flows)+len(r.pending) >= maxUDPFlowsPerAssociation || len(r.pending) >= maxPendingUDPDialsPerAssociation {
		r.mu.Unlock()
		return
	}
	if !r.acquireOutboundSlot() {
		r.mu.Unlock()
		return
	}
	if r.pending == nil {
		r.pending = map[string]*pendingUDPFlow{}
	}
	pf := &pendingUDPFlow{
		packets: [][]byte{bytes.Clone(data)},
		header:  bytes.Clone(header),
	}
	r.pending[dst] = pf
	r.wg.Add(1)
	go r.openFlow(dst, pf)
	r.mu.Unlock()
}

func (r *udpRelay) dropPending(dst string, pf *pendingUDPFlow) {
	r.mu.Lock()
	if r.pending[dst] == pf {
		delete(r.pending, dst)
	}
	r.mu.Unlock()
}

func (r *udpRelay) openFlow(dst string, pf *pendingUDPFlow) {
	defer r.wg.Done()
	releaseSlot := true
	defer func() {
		if releaseSlot {
			r.releaseOutboundSlot()
		}
	}()

	host, portStr, err := net.SplitHostPort(dst)
	if err != nil {
		r.dropPending(dst, pf)
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		r.dropPending(dst, pf)
		return
	}

	parentCtx := r.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	resolveCtx, cancel := context.WithTimeout(parentCtx, getUDPDialTimeout())
	defer cancel()

	var raddr *net.UDPAddr
	if ip := net.ParseIP(host); ip != nil {
		if !Target(ip) {
			r.dropPending(dst, pf)
			return
		}
		raddr = &net.UDPAddr{IP: ip, Port: port}
	} else {
		ips, err := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		if err != nil || len(ips) == 0 {
			r.dropPending(dst, pf)
			return
		}
		for _, ipAddr := range ips {
			if Target(ipAddr.IP) {
				raddr = &net.UDPAddr{IP: ipAddr.IP, Port: port, Zone: ipAddr.Zone}
				break
			}
		}
		if raddr == nil {
			r.dropPending(dst, pf)
			return
		}
	}

	out, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		r.dropPending(dst, pf)
		return
	}

	f := &udpFlow{out: out, header: pf.header}
	f.lastActive.Store(time.Now().UnixNano())

	r.mu.Lock()
	if r.pending[dst] == pf {
		delete(r.pending, dst)
	}
	if r.closed {
		r.mu.Unlock()
		_ = out.Close()
		return
	}
	r.flows[dst] = f
	queued := pf.packets
	pf.packets = nil
	r.wg.Add(1)
	r.mu.Unlock()

	releaseSlot = false
	go r.pumpReplies(dst, f)
	for _, pkt := range queued {
		f.write(pkt)
	}
}

// pumpReplies reads from an outbound socket and relays each reply back to the
// client, wrapped in the SOCKS5 UDP header naming its source. It ends only when
// both directions go idle for udpIdle.
func (r *udpRelay) pumpReplies(dst string, f *udpFlow) {
	defer r.wg.Done()
	defer func() {
		r.mu.Lock()
		if r.flows[dst] == f {
			delete(r.flows, dst)
		}
		r.mu.Unlock()
		_ = f.out.Close()
		r.releaseOutboundSlot()
	}()

	buf := make([]byte, 64*1024)
	hlen := copy(buf, f.header)
	for {
		idle := getUDPIdle()
		last := time.Unix(0, f.lastActive.Load())
		rem := idle - time.Since(last)
		if rem <= 0 {
			return
		}
		_ = f.out.SetReadDeadline(time.Now().Add(rem))
		n, err := f.out.Read(buf[hlen:])
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Since(time.Unix(0, f.lastActive.Load())) < getUDPIdle() {
					continue
				}
			}
			return
		}
		now := time.Now().UnixNano()
		f.lastActive.Store(now)
		r.lastActivity.Store(now)
		c := r.clientAddr()
		if c == nil {
			return
		}
		if _, err := r.relay.WriteToUDP(buf[:hlen+n], c); err != nil {
			return
		}
	}
}

func (r *udpRelay) clientAddr() *net.UDPAddr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.client
}

// A dedicated relay learns the source port from a valid datagram sent by
// the peer that owns its TCP control connection, respecting any non-zero
// DST.ADDR/DST.PORT declared in UDP ASSOCIATE.
func (r *udpRelay) acceptClient(from *net.UDPAddr) bool {
	if !r.ctrlIP.Equal(from.IP) {
		return false
	}
	if len(r.expectIP) > 0 && !r.expectIP.Equal(from.IP) {
		return false
	}
	if r.expectPort > 0 && from.Port != r.expectPort {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.client == nil {
		r.client = from
	}
	return r.client.Port == from.Port && r.client.Zone == from.Zone
}

func (r *udpRelay) setClient(a *net.UDPAddr) {
	r.mu.Lock()
	r.client = a
	r.mu.Unlock()
}

func (r *udpRelay) closeAll() {
	r.mu.Lock()
	r.closed = true
	cancel := r.cancel
	clear(r.pending)
	flows := make([]*udpFlow, 0, len(r.flows))
	for _, f := range r.flows {
		flows = append(flows, f)
	}
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, f := range flows {
		_ = f.out.Close()
	}
	r.wg.Wait()
}

// A receive loop often sees many consecutive datagrams for the same endpoint.
// Cache only the decoded address. Association and flow policy still run per packet.
type udpDestination struct {
	header  []byte
	address string
}

func (d *udpDestination) parse(packet []byte) (string, []byte, []byte, bool) {
	if len(d.header) != 0 && bytes.HasPrefix(packet, d.header) {
		return d.address, packet[len(d.header):], packet[:len(d.header)], true
	}
	host, port, data, header, ok := parseUDPDatagram(packet)
	if !ok {
		return "", nil, nil, false
	}
	d.header = append(d.header[:0], header...)
	d.address = net.JoinHostPort(host, strconv.Itoa(port))
	return d.address, data, header, true
}

// parseUDPDatagram splits a client datagram into destination and payload, and
// returns the SOCKS5 header (RSV/FRAG/ATYP/ADDR/PORT) to prepend on replies.
func parseUDPDatagram(b []byte) (host string, port int, data, header []byte, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 { // RSV, and FRAG must be 0 (no fragments)
		return
	}
	atyp := b[3]
	pos := 4
	switch atyp {
	case atypIPv4:
		if len(b) < pos+4+2 {
			return
		}
		host = net.IP(b[pos : pos+4]).String()
		pos += 4
	case atypIPv6:
		if len(b) < pos+16+2 {
			return
		}
		host = net.IP(b[pos : pos+16]).String()
		pos += 16
	case atypHost:
		if len(b) < pos+1 {
			return
		}
		l := int(b[pos])
		pos++
		if l == 0 || len(b) < pos+l+2 {
			return
		}
		host = string(b[pos : pos+l])
		pos += l
	default:
		return
	}
	port = int(binary.BigEndian.Uint16(b[pos : pos+2]))
	if port == 0 {
		return
	}
	pos += 2
	header = b[:pos] // borrowed until the next packet read
	data = b[pos:]
	return host, port, data, header, true
}
