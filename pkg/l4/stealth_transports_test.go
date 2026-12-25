package l4

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/dpi"
)

func TestZeroInterfaceStealthAndGamingTransports(t *testing.T) {
	// Local echo backend representing a service on Kharej 127.0.0.1:<target>.
	backend, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	targetPort := backend.Addr().(*net.TCPAddr).Port

	cases := []struct {
		transport string
		direct    bool
	}{
		{"stealth-tcp", false},
		{"stealth-tcp", true},
		{"stealth-ws", false},
		{"game-dtls", false},
		{"game-dtls", true},
		{"game-udp", false},
		{"game-fec", false},
		{"game-dup", false},
		{"wg-stealth", false},
		{"rudp-fec", false},
	}

	for _, tc := range cases {
		mode := "reverse"
		if tc.direct {
			mode = "direct"
		}
		t.Run(tc.transport+"-"+mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			tok := catalog.GenerateToken()
			tunPort := freePort(t)
			fwdPort := freePort(t)
			for fwdPort == tunPort {
				fwdPort = freePort(t)
			}

			iranCfg := Config{
				Role:      "iran",
				Transport: tc.transport,
				Direct:    tc.direct,
				Port:      tunPort,
				Token:     tok,
				Padding:   16,
				Profile:   catalog.ProfileEco,
				Conns:     1,
				Forwards:  []Forward{{Listen: fwdPort, Target: targetPort}},
				Logf:      t.Logf,
			}
			khCfg := Config{
				Role:      "kharej",
				Transport: tc.transport,
				Direct:    tc.direct,
				Port:      tunPort,
				Token:     tok,
				Padding:   16,
				Profile:   catalog.ProfileEco,
				Conns:     1,
				Forwards:  []Forward{{Listen: fwdPort, Target: targetPort}},
				Logf:      t.Logf,
			}
			if tc.direct {
				iranCfg.RemoteIP = "127.0.0.1"
			} else {
				khCfg.RemoteIP = "127.0.0.1"
			}

			var iranSt, khSt Stats
			iranErr := make(chan error, 1)
			khErr := make(chan error, 1)
			if tc.direct {
				go func() { khErr <- Run(ctx, khCfg, &khSt) }()
				time.Sleep(120 * time.Millisecond)
				go func() { iranErr <- Run(ctx, iranCfg, &iranSt) }()
			} else {
				go func() { iranErr <- Run(ctx, iranCfg, &iranSt) }()
				time.Sleep(120 * time.Millisecond)
				go func() { khErr <- Run(ctx, khCfg, &khSt) }()
			}
			defer func() {
				cancel()
				<-iranErr
				<-khErr
			}()

			// Wait for the tunnel link to come up.
			deadline := time.Now().Add(8 * time.Second)
			for iranSt.Links.Load() == 0 && time.Now().Before(deadline) {
				select {
				case err := <-iranErr:
					t.Fatalf("iran exited early: %v", err)
				case err := <-khErr:
					t.Fatalf("kharej exited early: %v", err)
				default:
				}
				time.Sleep(50 * time.Millisecond)
			}
			if iranSt.Links.Load() == 0 {
				t.Fatalf("%s (%s): link never came up", tc.transport, mode)
			}

			c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(fwdPort)), 3*time.Second)
			if err != nil {
				t.Fatalf("dial forward: %v", err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			payload := bytes.Repeat([]byte("mintunn-zero-iface-"), 200)
			if _, err := c.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo mismatch")
			}
		})
	}
}

func TestDPIKCPDialerSharesPacketSequence(t *testing.T) {
	for _, direct := range []bool{false, true} {
		role, peerRole := "kharej", "iran"
		if direct {
			role, peerRole = peerRole, role
		}
		t.Run(role, func(t *testing.T) {
			cfg := Config{
				Role: role, Direct: direct, Transport: "game-udp", Token: catalog.GenerateToken(),
				RemoteIP: "127.0.0.1", Port: 1, Conns: 2,
			}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			first, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			peer, err := newDPIPacketConn(nil, &Config{Role: peerRole, Transport: cfg.Transport, Token: cfg.Token})
			if err != nil {
				t.Fatal(err)
			}
			for i, conn := range []*dpiPacketConn{first, second, first, second} {
				payload := []byte{byte(i)}
				got, err := peer.rx.Open(nil, conn.tx.Seal(nil, payload, 16))
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("packet %d: got %x, error %v", i, got, err)
				}
			}
		})
	}
}

func TestDPIKCPSharesDialerSequenceAndClampsFECConns(t *testing.T) {
	for _, tc := range []struct {
		transport string
		conns     int
		wantConns int
	}{
		{"game-udp", 1, 1},
		{"game-fec", 2, 1},
		{"rudp-fec", 2, 1},
	} {
		t.Run(tc.transport, func(t *testing.T) {
			cfg := Config{
				Role: "kharej", Transport: tc.transport, Token: catalog.GenerateToken(),
				RemoteIP: "127.0.0.1", Port: 1, Conns: tc.conns,
			}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			if cfg.Conns != tc.wantConns {
				t.Fatalf("Conns = %d, want %d", cfg.Conns, tc.wantConns)
			}
			if cfg.sharedTX == nil {
				t.Fatal("DPI UDP dialer must share a monotonic transmit FastAEAD across reconnects")
			}
			first, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newDPIPacketConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			if first.tx != second.tx {
				t.Fatal("reconnected DPI sockets did not share transmit FastAEAD")
			}
		})
	}
}

func TestGameDUPAcceptsBothDialedSockets(t *testing.T) {
	newSocket := func() *net.UDPConn {
		t.Helper()
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	token := catalog.GenerateToken()
	cfg := Config{
		Role: "kharej", Transport: "game-dup", Token: token,
		RemoteIP: "127.0.0.1", Port: 1, Conns: 2,
	}
	if err := cfg.check(); err != nil {
		t.Fatal(err)
	}
	receiver, err := newDPIPacketConn(newSocket(), &Config{Role: "iran", Transport: cfg.Transport, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	for _, payload := range []string{"first socket", "second socket"} {
		sender, err := newDPIPacketConn(newSocket(), &cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sender.WriteTo([]byte(payload), receiver.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		var got [64]byte
		n, addr, err := receiver.ReadFrom(got[:])
		if err != nil {
			t.Fatal(err)
		}
		if string(got[:n]) != payload || addr.String() != sender.LocalAddr().String() {
			t.Fatalf("got %q from %s, want %q from %s", got[:n], addr, payload, sender.LocalAddr())
		}
	}
}

func TestLegacyStealthSocketsShareOnlySendCipher(t *testing.T) {
	for _, transport := range []string{"stealth-tcp", "stealth-ws"} {
		t.Run(transport, func(t *testing.T) {
			cfg := Config{Role: "iran", Transport: transport, Token: catalog.GenerateToken(), Port: 1}
			if err := cfg.check(); err != nil {
				t.Fatal(err)
			}
			first, err := newStealthRecordConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			second, err := newStealthRecordConn(nil, &cfg)
			if err != nil {
				t.Fatal(err)
			}
			if first.tx != second.tx || first.rx == second.rx {
				t.Fatal("sockets must share their send sequence and own their receive window")
			}
		})
	}
}

func TestDPIKCPUsesFramedPacketIO(t *testing.T) {
	var packet net.PacketConn = &dpiPacketConn{}
	if _, ok := packet.(syscall.Conn); ok {
		t.Fatal("KCP must not access the raw socket behind the framing layer")
	}
	if _, ok := packet.(interface {
		ReadMsgUDP([]byte, []byte) (int, int, int, *net.UDPAddr, error)
	}); ok {
		t.Fatal("KCP must read through the framed packet connection")
	}
}

type fakePacket struct {
	data []byte
	addr net.Addr
}

type fakePacketConn struct {
	net.PacketConn
	written []fakePacket
	reads   []fakePacket
}

func (f *fakePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.written = append(f.written, fakePacket{data: bytes.Clone(p), addr: addr})
	return len(p), nil
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(f.reads) == 0 {
		return 0, nil, io.EOF
	}
	pkt := f.reads[0]
	f.reads = f.reads[1:]
	return copy(p, pkt.data), pkt.addr, nil
}

func TestDPIFECAuthenticatesParityAADAndPreservesVerifiedPeerAddr(t *testing.T) {
	token := catalog.GenerateToken()
	txCfg := Config{Role: "kharej", Transport: "game-fec", Token: token, RemoteIP: "127.0.0.1", Port: 1}
	if err := txCfg.check(); err != nil {
		t.Fatal(err)
	}
	txFake := &fakePacketConn{}
	sender, err := newDPIPacketConn(nil, &txCfg)
	if err != nil {
		t.Fatal(err)
	}
	sender.PacketConn = txFake

	rxFake := &fakePacketConn{}
	receiver, err := newDPIPacketConn(nil, &Config{Role: "iran", Transport: "game-fec", Token: token})
	if err != nil {
		t.Fatal(err)
	}
	receiver.PacketConn = rxFake

	realPeer := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 5000}
	spoofPeer := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 99), Port: 6666}

	// Send two data shards -> produces shard 0, shard 1, and authenticated parity.
	if _, err := sender.WriteTo([]byte("shard-zero-data"), realPeer); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.WriteTo([]byte("shard-one-data"), realPeer); err != nil {
		t.Fatal(err)
	}
	if len(txFake.written) != 3 {
		t.Fatalf("expected 3 wire packets (2 data + 1 parity), got %d", len(txFake.written))
	}
	pkt0, pkt1, pktParity := txFake.written[0].data, txFake.written[1].data, txFake.written[2].data

	// Forge an unauthenticated parity packet for group 1 and inject it BEFORE real packets.
	forgedParity := bytes.Clone(pktParity)
	forgedParity[len(forgedParity)-1] ^= 0xff

	// Tamper (group, shard) header on pkt0 -> AAD must reject it.
	tamperedAAD := bytes.Clone(pkt0)
	tamperedAAD[4] = dpi.ShardData1

	// Deliver forged parity, tampered AAD, real shard 1 (from realPeer), and
	// real parity arriving from spoofPeer -> must recover shard 0 with realPeer addr!
	rxFake.reads = []fakePacket{
		{data: forgedParity, addr: spoofPeer},
		{data: tamperedAAD, addr: spoofPeer},
		{data: pkt1, addr: realPeer},
		{data: pktParity, addr: spoofPeer},
	}

	buf := make([]byte, 2048)
	n, addr, err := receiver.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "shard-one-data" || addr.String() != realPeer.String() {
		t.Fatalf("first read = %q from %v (err=%v)", buf[:n], addr, err)
	}
	n, addr, err = receiver.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "shard-zero-data" || addr.String() != realPeer.String() {
		t.Fatalf("recovered read = %q from %v (err=%v), want shard-zero-data from %v", buf[:n], addr, err, realPeer)
	}
}

type chunkedTimeoutConn struct {
	net.Conn
	chunks [][]byte
}

func (c *chunkedTimeoutConn) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	ch := c.chunks[0]
	if len(ch) == 0 {
		c.chunks = c.chunks[1:]
		return 0, syscall.ETIMEDOUT
	}
	n := copy(p, ch)
	if n < len(ch) {
		c.chunks[0] = ch[n:]
	} else {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func TestStealthRecordConnSurvivesPartialReadTimeoutAndUnwraps(t *testing.T) {
	token := catalog.GenerateToken()
	txCfg := Config{Role: "iran", Transport: "stealth-tcp", Token: token, Port: 1}
	if err := txCfg.check(); err != nil {
		t.Fatal(err)
	}
	rxCfg := Config{Role: "kharej", Transport: "stealth-tcp", Token: token, Port: 1, RemoteIP: "127.0.0.1"}
	if err := rxCfg.check(); err != nil {
		t.Fatal(err)
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	writer, err := newStealthRecordConn(a, &txCfg)
	if err != nil {
		t.Fatal(err)
	}
	if writer.UnderlyingConn() != a {
		t.Fatal("UnderlyingConn did not return wrapped conn")
	}

	wireCh := make(chan []byte, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, b)
		wireCh <- buf.Bytes()
	}()
	const want = "stealth framing survives partial timeout"
	if _, err := writer.Write([]byte(want)); err != nil {
		t.Fatal(err)
	}
	_ = writer.CloseWrite()
	wire := <-wireCh

	// Split the wire record across partial header + timeout + partial body + timeout + rest.
	chunked := &chunkedTimeoutConn{
		chunks: [][]byte{wire[:2], nil, wire[2:8], nil, wire[8:]},
	}
	reader, err := newStealthRecordConn(chunked, &rxCfg)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	tmp := make([]byte, 64)
	for {
		n, err := reader.Read(tmp)
		if n > 0 {
			got = append(got, tmp[:n]...)
		}
		if err == syscall.ETIMEDOUT {
			continue
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("unexpected read error after partial timeout: %v", err)
		}
	}
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
