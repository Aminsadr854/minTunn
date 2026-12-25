//go:build linux

package pck

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func testPckHandshakeConn(t *testing.T, server bool, port, local uint16, ip, peer string) *pckConn {
	t.Helper()
	c := &pckConn{
		server: server,
		local:  local,
		port:   port,
		peerIP: net.ParseIP(peer).To4(),
		egress: &pckEgress{
			Iface:   &net.Interface{MTU: 1500},
			LocalIP: net.ParseIP(ip).To4(),
			LinkLen: pckEthHeaderLen,
		},
		options: Options{Handshake: true},
		peers:   make(map[pckPeerKey]*pckPeer),
		done:    make(chan struct{}),
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func feedPckHandshake(c *pckConn, remote *net.UDPAddr, flags TCPFlags, seq, ack uint32, data string) bool {
	frame := assemblePckFrame(make([]byte, pckFrameLen(len(data))), pckFrameParams{
		SrcIP: remote.IP, DstIP: c.egress.LocalIP,
		SrcPort: uint16(remote.Port), DstPort: c.local,
		Flags: flags, Seq: seq, Ack: ack, Payload: []byte(data),
	})
	_, _, accepted := c.accept(frame)
	return accepted
}

func TestPckListenerHandshakeGatesPayload(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "198.51.100.1")
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 50000}
	key := handshakePeerKey(remote)
	other := &net.UDPAddr{IP: net.ParseIP("198.51.100.2"), Port: remote.Port}
	seq := ^uint32(0) // the opening SYN consumes one byte and wraps to zero

	if feedPckHandshake(c, other, FlagSYN, seq, 0, "") || len(c.peers) != 0 {
		t.Fatal("unexpected peer created handshake state")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, 1, "early") || len(c.peers) != 0 {
		t.Fatal("payload without a SYN created handshake state")
	}
	if feedPckHandshake(c, remote, FlagSYN, seq, 0, "") {
		t.Fatal("SYN reached the datagram consumer")
	}
	p := c.peers[key]
	if p == nil || p.handshake.ready || p.ack != 0 || p.seq != p.handshake.localISN+1 {
		t.Fatalf("unexpected pending handshake: %+v", p)
	}
	ack := p.seq
	feedPckHandshake(c, remote, FlagSYN, seq, 0, "")
	if c.peers[key] != p {
		t.Fatal("duplicate SYN changed the sequence challenge")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack+1, "wrong ACK") || p.handshake.ready {
		t.Fatal("wrong ACK completed the handshake")
	}
	if feedPckHandshake(c, remote, FlagACK, 1, ack, "") || p.handshake.ready {
		t.Fatal("wrong sequence completed the handshake")
	}
	if feedPckHandshake(c, remote, FlagACK, 0, ack, "") || !p.handshake.ready {
		t.Fatal("final ACK did not open the carrier")
	}
	if feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack+1, "future ACK") {
		t.Fatal("payload acknowledged bytes never sent")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 0, ack, "data") || p.ack != 4 {
		t.Fatal("valid established payload did not advance the ACK")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 17, ack, "reordered") {
		t.Fatal("lost datagram blocked subsequent tunnel traffic")
	}

	feedPckHandshake(c, remote, FlagSYN, 80, 0, "")
	r := p.handshake.reopen
	if r == nil || c.peers[key] != p {
		t.Fatal("reopening SYN replaced carrier before answering its challenge")
	}
	feedPckHandshake(c, remote, FlagACK, 81, r.seq, "")
	if c.peers[key] != r || !r.handshake.ready {
		t.Fatal("valid reopening handshake did not replace the old state")
	}
}

func TestPckDialerHandshakeQueuesBeforeSYNACK(t *testing.T) {
	c := testPckHandshakeConn(t, false, 9000, 50000, "198.51.100.1", "192.0.2.1")
	remote := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 9000}
	wrongPort := &net.UDPAddr{IP: remote.IP, Port: 9001}
	if n, err := c.WriteTo([]byte("msg"), wrongPort); n != 0 || err == nil {
		t.Fatalf("wrong destination port received an outgoing packet: %d, %v", n, err)
	}
	if n, err := c.WriteTo(make([]byte, 1500-pckOverhead+1), remote); n != 0 || !errors.Is(err, unix.EMSGSIZE) {
		t.Fatalf("oversized datagram was queued: %d, %v", n, err)
	}
	msg := []byte("first")
	if n, err := c.WriteTo(msg, remote); n != len(msg) || err != nil {
		t.Fatalf("queue first datagram: %d, %v", n, err)
	}
	key := handshakePeerKey(remote)
	snapshot := func() (pckHandshake, uint32, uint32) {
		c.mu.Lock()
		defer c.mu.Unlock()
		p := c.peers[key]
		if p == nil {
			t.Fatal("dialer did not create a peer")
		}
		return p.handshake, p.seq, p.ack
	}
	state, ack, _ := snapshot()
	msg[0] = 'x'
	if len(state.pending) != 1 || string(state.pending[0]) != "first" || state.ready {
		t.Fatal("initial data was sent or caller buffer retained")
	}
	feedPckHandshake(c, remote, FlagSYN|FlagACK, 321, ack+1, "")
	if state, seq, _ := snapshot(); state.ready || seq != ack {
		t.Fatal("wrong SYN-ACK opened the carrier")
	}
	feedPckHandshake(c, remote, FlagSYN|FlagACK, 321, ack, "")
	state, seq, reply := snapshot()
	if !state.ready || reply != 322 || len(state.pending) != 0 || seq != ack+5 {
		t.Fatal("valid SYN-ACK did not send the queued datagram")
	}
	if !feedPckHandshake(c, remote, FlagPSH|FlagACK, 322, seq, "reply") {
		t.Fatal("dialer dropped established payload")
	}
}

func TestPckHandshakePeerTableRemainsBounded(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "")
	now := time.Now()
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 40000}
	for i := range pckMaxPeers + 1 {
		addr := &net.UDPAddr{IP: remote.IP, Port: remote.Port + i}
		c.acceptPckHandshake(pckSegment{Flags: FlagSYN, Seq: 1}, addr, now)
	}
	if len(c.peers) > pckMaxPeers {
		t.Fatalf("handshake table has %d entries, limit %d", len(c.peers), pckMaxPeers)
	}
}

func TestPckHandshakeListenerGuardScopesKnownPeerWithoutPort(t *testing.T) {
	rules := scopedPckRules("test", 9000, 9000, "eth0", "192.0.2.1", "198.51.100.1", 0)
	output := strings.Join(rules[0], " ")
	incoming := strings.Join(rules[1], " ")
	if !strings.Contains(output, "-o eth0 -s 192.0.2.1 -d 198.51.100.1 --sport 9000") ||
		!strings.Contains(incoming, "-i eth0 -d 192.0.2.1 -s 198.51.100.1 --dport 9000") {
		t.Fatalf("bad listener rule scopes: %v", rules)
	}
}

func TestPckNonHandshakeServerGuardScopesPeerWithoutPort(t *testing.T) {
	c := &pckConn{
		server:   true,
		port:     9000,
		local:    9000,
		guardLo:  9000,
		guardHi:  9000,
		tunnelID: "aabbccdd",
		peerIP:   net.ParseIP("198.51.100.1").To4(),
		options:  Options{Handshake: false},
	}
	eg := &pckEgress{
		Iface:   &net.Interface{Name: "eth0"},
		LocalIP: net.ParseIP("192.0.2.1").To4(),
	}
	rules := c.guardRules(eg)
	output := strings.Join(rules[0], " ")
	incoming := strings.Join(rules[1], " ")
	if strings.Contains(output, "--dport 9000") || strings.Contains(incoming, "--sport 9000") {
		t.Fatalf("non-handshake server guard must not constrain client ephemeral port: %v", rules)
	}
	if !strings.Contains(output, "-o eth0 -s 192.0.2.1 -d 198.51.100.1 --sport 9000") ||
		!strings.Contains(incoming, "-i eth0 -d 192.0.2.1 -s 198.51.100.1 --dport 9000") {
		t.Fatalf("unexpected non-handshake server guard rules: %v", rules)
	}
}

func TestPckEvictLockedProtectsEstablishedHandshakePeers(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "")
	now := time.Now()
	estAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.10").To4(), Port: 40000}
	estKey := handshakePeerKey(estAddr)
	c.peers[estKey] = &pckPeer{
		addr: estAddr,
		used: now.Add(-time.Minute).UnixNano(),
		sent: false, // established peer that has not yet been replied to
		handshake: pckHandshake{
			ready:   true,
			started: now.Add(-time.Minute),
			lastRX:  now,
		},
	}

	// Add an expired half-open peer and flood with fresh half-open SYNs.
	expiredAddr := &net.UDPAddr{IP: net.ParseIP("198.51.100.11").To4(), Port: 40001}
	expiredKey := handshakePeerKey(expiredAddr)
	c.peers[expiredKey] = pckSynReceived(expiredAddr, 1, now.Add(-2*pckHandshakeTimeout))

	for i := 0; i < pckMaxPeers+200; i++ {
		addr := &net.UDPAddr{IP: net.ParseIP("198.51.100.20").To4(), Port: 10000 + i}
		c.acceptPckHandshake(pckSegment{Flags: FlagSYN, Seq: uint32(i + 1)}, addr, now)
	}
	if _, ok := c.peers[estKey]; !ok {
		t.Fatal("SYN flood evicted an established handshake peer")
	}
	if _, ok := c.peers[expiredKey]; ok {
		t.Fatal("expired half-open handshake peer was not evicted")
	}
}

func TestPckHandshakeZeroTSValDoesNotClobberLastTS(t *testing.T) {
	c := testPckHandshakeConn(t, true, 9000, 9000, "192.0.2.1", "198.51.100.1")
	remote := &net.UDPAddr{IP: net.ParseIP("198.51.100.1").To4(), Port: 50000}
	key := handshakePeerKey(remote)

	feedWithTS := func(flags TCPFlags, seq, ack, ts uint32, data string) bool {
		frame := assemblePckFrame(make([]byte, pckFrameLen(len(data))), pckFrameParams{
			SrcIP: remote.IP, DstIP: c.egress.LocalIP,
			SrcPort: uint16(remote.Port), DstPort: c.local,
			Flags: flags, Seq: seq, Ack: ack, TSVal: ts, Payload: []byte(data),
		})
		_, _, ok := c.accept(frame)
		return ok
	}

	feedWithTS(FlagSYN, 100, 0, 7777, "")
	p := c.peers[key]
	if p == nil {
		t.Fatal("missing peer after SYN")
	}
	feedWithTS(FlagACK, 101, p.seq, 8888, "")
	if !feedWithTS(FlagPSH|FlagACK, 101, p.seq, 9999, "abcd") {
		t.Fatal("first data segment rejected")
	}
	if p.lastTS != 9999 {
		t.Fatalf("lastTS = %d, want 9999", p.lastTS)
	}
	if !feedWithTS(FlagPSH|FlagACK, 105, p.seq, 0, "efgh") {
		t.Fatal("second data segment with TSVal=0 rejected")
	}
	if p.lastTS != 9999 {
		t.Fatalf("zero TSVal clobbered lastTS to %d, want 9999", p.lastTS)
	}
}

func TestPckSendSegmentEnforcesMaxIPv4Payload(t *testing.T) {
	c := &pckConn{
		server: true,
		local:  9000,
		port:   9000,
		egress: &pckEgress{
			Iface:   &net.Interface{MTU: 65535},
			LocalIP: net.ParseIP("192.0.2.1").To4(),
			LinkLen: pckEthHeaderLen,
		},
		flags:   []TCPFlags{FlagPSH | FlagACK},
		peers:   make(map[pckPeerKey]*pckPeer),
		closeCh: make(chan struct{}),
	}
	dst := &net.UDPAddr{IP: net.ParseIP("198.51.100.1").To4(), Port: 50000}
	oversized := make([]byte, 65535-pckOverhead+1)
	if _, err := c.sendSegment(dst, 1, 1, 0, FlagPSH|FlagACK, oversized); !errors.Is(err, unix.EMSGSIZE) {
		t.Fatalf("sendSegment oversized payload: got %v, want EMSGSIZE", err)
	}
}

func TestPckCloseInterruptsRxLinkDown(t *testing.T) {
	c := &pckConn{
		egress:  &pckEgress{Iface: &net.Interface{Index: 999999, Name: "nonexistent0"}},
		closeCh: make(chan struct{}),
	}
	done := make(chan bool, 1)
	streak := 10 // max backoff = 1s
	go func() {
		done <- c.rxLinkDown(unix.ENETDOWN, &streak)
	}()
	time.Sleep(20 * time.Millisecond)
	start := time.Now()
	_ = c.Close()
	got := <-done
	if got {
		t.Fatal("rxLinkDown returned true after Close")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Close took %v to interrupt rxLinkDown, want immediate wakeup", elapsed)
	}
}

func TestPckRouteTowardReader(t *testing.T) {
	hexHost := func(a, b, c, d byte) string {
		ip := [4]byte{a, b, c, d}
		return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(ip[:]))
	}
	table := strings.Join([]string{
		"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT",
		// Down route (flags=0002, no RTF_UP) with /24 prefix — must be ignored!
		fmt.Sprintf("ethDown\t%s\t%s\t0002\t0\t0\t0\t%s\t0\t0\t0", hexHost(203, 0, 113, 0), hexHost(10, 0, 0, 1), hexHost(255, 255, 255, 0)),
		// Higher metric default route
		fmt.Sprintf("ethSlow\t%s\t%s\t0003\t0\t0\t600\t%s\t0\t0\t0", hexHost(0, 0, 0, 0), hexHost(10, 0, 0, 254), hexHost(0, 0, 0, 0)),
		// Lower metric default route — must win tie-break!
		fmt.Sprintf("ethFast\t%s\t%s\t0003\t0\t0\t100\t%s\t0\t0\t0", hexHost(0, 0, 0, 0), hexHost(10, 0, 1, 1), hexHost(0, 0, 0, 0)),
		// On-link /24 route
		fmt.Sprintf("ethLan\t%s\t%s\t0001\t0\t0\t50\t%s\t0\t0\t0", hexHost(198, 51, 100, 0), hexHost(0, 0, 0, 0), hexHost(255, 255, 255, 0)),
	}, "\n")

	iface, gw, err := routeTowardReader(strings.NewReader(table), net.IPv4(203, 0, 113, 55))
	if err != nil {
		t.Fatal(err)
	}
	if iface != "ethFast" || !gw.Equal(net.IPv4(10, 0, 1, 1)) {
		t.Fatalf("default route = (%q, %v), want (ethFast, 10.0.1.1)", iface, gw)
	}

	iface, gw, err = routeTowardReader(strings.NewReader(table), net.IPv4(198, 51, 100, 7))
	if err != nil {
		t.Fatal(err)
	}
	if iface != "ethLan" || gw != nil {
		t.Fatalf("on-link route = (%q, %v), want (ethLan, nil)", iface, gw)
	}
}
