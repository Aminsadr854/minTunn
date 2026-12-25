package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/crypto"
	"mintunn/pkg/dpi"
	"mintunn/pkg/tunnel"
)

func TestSelfTestPasses(t *testing.T) {
	if err := runSelfTest(); err != nil {
		t.Fatal(err)
	}
}

func TestWorkerCountScaling(t *testing.T) {
	for _, prof := range []string{"eco", "turbo", "hyper"} {
		if got := workerCount("rudp-fec", prof); got != 1 {
			t.Fatalf("rudp-fec (%s) must use 1 ordered worker, got %d", prof, got)
		}
		if got := workerCount("game-fec", prof); got != 1 {
			t.Fatalf("game-fec (%s) must use 1 ordered worker, got %d", prof, got)
		}
	}
	wantEco := min(max(runtime.NumCPU()/2, 1), 2)
	wantTurbo := min(max(runtime.NumCPU(), 2), 8)
	wantHyper := min(max(runtime.NumCPU()*2, 4), 16)
	for _, kind := range []string{"game-dtls", "wg-stealth", "eoip", "game-udp"} {
		if got := workerCount(kind, catalog.ProfileEco); got != wantEco {
			t.Fatalf("workerCount(%q, eco) = %d, want %d", kind, got, wantEco)
		}
		if got := workerCount(kind, catalog.ProfileTurbo); got != wantTurbo {
			t.Fatalf("workerCount(%q, turbo) = %d, want %d", kind, got, wantTurbo)
		}
		if got := workerCount(kind, catalog.ProfileHyper); got != wantHyper {
			t.Fatalf("workerCount(%q, hyper) = %d, want %d", kind, got, wantHyper)
		}
	}
}

func TestLoadConfigReversePassiveIran(t *testing.T) {
	f := filepath.Join(t.TempDir(), "t1.env")
	content := "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nLOCAL_IP=\"198.51.100.1\"\nREMOTE_IP=\"0.0.0.0\"\nPORT=\"24001\"\nSECRET=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"\nREVERSE=\"1\"\n"
	if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(f)
	if err != nil {
		t.Fatalf("loadConfig failed: %v", err)
	}
	if !cfg.reverse || !cfg.isPassive() {
		t.Fatalf("expected passive reverse config, got %+v", cfg)
	}
}

func TestLoadQUICDatagramConfig(t *testing.T) {
	tc := catalog.TunnelConfig{
		Name: "ir-quic", Role: "iran", Method: catalog.MethodQUICDatagram, DirectL4: true,
		LocalIP: "198.51.100.1", RemoteIP: "203.0.113.2", Port: 3081, Token: catalog.GenerateToken(),
		QUICObfuscate: true, QUICCongestion: "bbr",
	}
	writeAndLoad := func() (config, error) {
		t.Helper()
		f := filepath.Join(t.TempDir(), "ir-quic.env")
		if err := os.WriteFile(f, []byte(tunnel.Env(tc)), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(f)
	}
	if _, err := writeAndLoad(); err != tunnel.ErrStreamPeerIdentityRequired {
		t.Fatalf("load without mandatory listener fingerprint: %v", err)
	}
	tc.StreamTLS, tc.StreamPin = true, catalog.GenerateToken()
	cfg, err := writeAndLoad()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.reverse || !cfg.streamTLS || cfg.streamPin != tc.StreamPin || !cfg.quicObfuscate || cfg.quicCongestion != "bbr" {
		t.Fatal("engine did not load the direct mode, pinned TLS, and QUIC options")
	}
	tc.StreamPadding = 8
	if _, err := writeAndLoad(); err == nil {
		t.Fatal("engine accepted TLS record padding for QUIC")
	}
	tc.StreamPadding, tc.QUICCongestion = 0, "cubic"
	if _, err := writeAndLoad(); err == nil {
		t.Fatal("engine accepted an unsupported QUIC congestion controller")
	}
}

func TestReverseEndToEndIranTrafficToKharej(t *testing.T) {
	const sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	iranConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer iranConn.Close()
	kharejConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer kharejConn.Close()

	// Iran starts passive (peer == nil, does not know Kharej's IP/port).
	iranTx, _ := crypto.NewFastAEAD(sec, "iran>kharej")
	iranRx, _ := crypto.NewFastAEAD(sec, "kharej>iran")
	iranFr, _ := dpi.NewFramer(dpi.ProfileDTLS13, sec)
	iranTun := &udpTunnel{
		cfg:    config{kind: "dtls-1.3", role: "iran", reverse: true, padding: 16},
		conn:   iranConn,
		tx:     iranTx,
		rx:     iranRx,
		framer: iranFr,
	}
	if iranTun.peer.Load() != nil {
		t.Fatal("iran peer must start nil in reverse mode")
	}

	// Kharej dials Iran first with a keepalive packet.
	kharejTx, _ := crypto.NewFastAEAD(sec, "kharej>iran")
	kharejRx, _ := crypto.NewFastAEAD(sec, "iran>kharej")
	kharejFr, _ := dpi.NewFramer(dpi.ProfileDTLS13, sec)

	ka := kharejFr.Wrap(kharejTx.Seal(nil, nil, 16))
	if _, err := kharejConn.WriteToUDP(ka, iranConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}

	// Iran receives the keepalive, authenticates Kharej, and learns Kharej's UDP endpoint.
	buf := make([]byte, 2048)
	n, src, err := iranConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := iranTun.framer.Unwrap(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	iranTun.deliver(ct, src.AddrPort(), make([]byte, 2048), nil)
	if iranTun.peer.Load() == nil || iranTun.peer.Load().Port != kharejConn.LocalAddr().(*net.UDPAddr).Port {
		t.Fatalf("iran did not learn kharej address: got %v", iranTun.peer.Load())
	}

	// Now user traffic arrives at Iran -> Iran encrypts and sends it to the learned Kharej endpoint -> Kharej receives it.
	userTraffic := []byte("user-tcp-syn-to-443-from-iran-to-kharej")
	wireFromIran := iranTun.framer.(*dpi.Framer).Wrap(iranTun.tx.Seal(nil, userTraffic, 16))
	if _, err := iranConn.WriteToUDP(wireFromIran, iranTun.peer.Load()); err != nil {
		t.Fatal(err)
	}
	n, _, err = kharejConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := kharejFr.Unwrap(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	gotTraffic, err := kharejRx.Open(nil, unwrapped)
	if err != nil || !bytes.Equal(gotTraffic, userTraffic) {
		t.Fatalf("kharej did not receive iran traffic: got %q, err %v", gotTraffic, err)
	}
}

func TestReverseCarrierTLSRecordHandshakeAndFraming(t *testing.T) {
	const sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	iranR, err := newRevCarrier(config{kind: "gre", role: "iran", reverse: true, secret: sec, padding: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer iranR.shutdown()
	iranDev := newChanDev()
	iranR.dev = iranDev
	kharejR, err := newRevCarrier(config{kind: "gre", role: "kharej", reverse: true, secret: sec, padding: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer kharejR.shutdown()

	cIran, cKharej := net.Pipe()
	defer cIran.Close()
	defer cKharej.Close()

	// Iran serves the connection requiring challenge-response auth from Kharej.
	go iranR.serveConn(cIran, nil, nil)

	// Kharej completes the challenge-response handshake and obtains per-stream keys.
	khTx, khRx, err := kharejR.openStream(cKharej)
	if err != nil {
		t.Fatalf("kharej openStream failed: %v", err)
	}

	// Send inner GRE packet from Kharej -> Iran and verify Iran delivers it.
	innerGRE := []byte("inner-gre-packet-over-172.31.1.1-to-172.31.1.2")
	if err := writeFrame(cKharej, khTx.Seal(nil, innerGRE, 16), make([]byte, 2048)); err != nil {
		t.Fatalf("kharej writeFrame failed: %v", err)
	}
	select {
	case got := <-iranDev.wr:
		if !bytes.Equal(got, innerGRE) {
			t.Fatalf("iran delivered %q, want %q", got, innerGRE)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("iran did not deliver inner GRE packet")
	}

	// Enqueue inner GRE packet from Iran -> Kharej over the registered stream.
	deadline := time.Now().Add(2 * time.Second)
	for iranR.pickConn(0) == nil && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	st := iranR.pickConn(0)
	if st == nil {
		t.Fatal("iran did not register authenticated stream")
	}
	bp := revPktPool.Get().(*[]byte)
	*bp = append((*bp)[:0], innerGRE...)
	if !st.enqueue(bp) {
		revPktPool.Put(bp)
		t.Fatal("enqueue failed")
	}
	frame, err := readFrame(cKharej, make([]byte, 5), make([]byte, 2048))
	if err != nil {
		t.Fatalf("readFrame failed: %v", err)
	}
	pt, err := khRx.Open(nil, frame)
	if err != nil || !bytes.Equal(pt, innerGRE) {
		t.Fatalf("kharej failed to open reverse carrier frame: got %q, err %v", pt, err)
	}
}

func TestPinnedPeerAndPassiveMigrationRateLimit(t *testing.T) {
	const sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tx, _ := crypto.NewFastAEAD(sec, "kharej>iran")
	rx, _ := crypto.NewFastAEAD(sec, "kharej>iran")

	// Non-passive tunnel pinned to 203.0.113.5 rejects packets from other IPs.
	pinned := &udpTunnel{
		rx:           rx,
		pinnedPeerIP: netip.MustParseAddr("203.0.113.5"),
	}
	pinned.storePeer(netip.MustParseAddrPort("203.0.113.5:24001"))
	spoofedSrc := netip.MustParseAddrPort("198.51.100.99:24001")
	if _, ok := pinned.open(tx.Seal(nil, []byte("hi"), 0), spoofedSrc, make([]byte, 256)); ok {
		t.Fatal("pinned tunnel accepted packet from spoofed IP")
	}
	if cur, _ := pinned.loadPeerAP(); cur.Addr().String() != "203.0.113.5" {
		t.Fatalf("pinned peer was hijacked to %s", cur)
	}

	// Passive tunnel learns initial peer, then rate-limits rapid IP flapping.
	rx2, _ := crypto.NewFastAEAD(sec, "kharej>iran")
	tx2, _ := crypto.NewFastAEAD(sec, "kharej>iran")
	passive := &udpTunnel{rx: rx2}
	first := netip.MustParseAddrPort("203.0.113.10:30001")
	second := netip.MustParseAddrPort("203.0.113.20:30002")
	if _, ok := passive.open(tx2.Seal(nil, []byte("a"), 0), first, make([]byte, 256)); !ok {
		t.Fatal("initial passive packet rejected")
	}
	if cur, _ := passive.loadPeerAP(); cur != first {
		t.Fatalf("got peer %s, want %s", cur, first)
	}
	// Immediate IP migration is rate-limited.
	if _, ok := passive.open(tx2.Seal(nil, []byte("b"), 0), second, make([]byte, 256)); !ok {
		t.Fatal("authenticated packet rejected")
	}
	if cur, _ := passive.loadPeerAP(); cur != first {
		t.Fatalf("rapid passive IP migration was not rate-limited: got %s", cur)
	}
	// After cooldown elapses, legitimate migration succeeds.
	passive.peerMu.Lock()
	passive.lastPeerIPChange = time.Now().Add(-peerMigrationMinInterval - time.Second)
	passive.peerMu.Unlock()
	if _, ok := passive.open(tx2.Seal(nil, []byte("c"), 0), second, make([]byte, 256)); !ok {
		t.Fatal("post-cooldown packet rejected")
	}
	if cur, _ := passive.loadPeerAP(); cur != second {
		t.Fatalf("post-cooldown migration failed: got %s, want %s", cur, second)
	}
}

func TestLoadConfigValidationHardening(t *testing.T) {
	sec := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	writeEnv := func(content string) string {
		t.Helper()
		f := filepath.Join(t.TempDir(), "test.env")
		if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	badCases := []struct {
		name string
		env  string
	}{
		{"wireguard-reverse", "NAME=\"wg1\"\nDEV=\"mt-wg1\"\nROLE=\"iran\"\nKIND=\"wireguard\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"51820\"\nSECRET=\"" + sec + "\"\nREVERSE=\"1\"\n"},
		{"bad-port-text", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"abc\"\nSECRET=\"" + sec + "\"\n"},
		{"port-overflow", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"70000\"\nSECRET=\"" + sec + "\"\n"},
		{"reverse-gre-port-zero", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"kharej\"\nKIND=\"gre\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"0\"\nSECRET=\"" + sec + "\"\nREVERSE=\"1\"\n"},
		{"bad-padding", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"24001\"\nPADDING=\"300\"\nSECRET=\"" + sec + "\"\n"},
		{"bad-rate", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"24001\"\nRATE_MBIT=\"-5\"\nSECRET=\"" + sec + "\"\n"},
		{"bad-tunnel-id", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"eoip\"\nREMOTE_IP=\"203.0.113.5\"\nTUNNEL_ID=\"70000\"\n"},
		{"bad-dev-traversal", "NAME=\"t1\"\nDEV=\"../evil\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"24001\"\nSECRET=\"" + sec + "\"\n"},
		{"bad-name-slash", "NAME=\"a/b\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"24001\"\nSECRET=\"" + sec + "\"\n"},
		{"bad-remote-ip", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"not-an-ip\"\nPORT=\"24001\"\nSECRET=\"" + sec + "\"\n"},
		{"ipv6-on-ipv4-udpcrypt", "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"dtls-1.3\"\nREMOTE_IP=\"2001:db8::1\"\nPORT=\"24001\"\nSECRET=\"" + sec + "\"\n"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadConfig(writeEnv(tc.env)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// Verify l4Config derives PeerPinPath from configDir instead of hardcoding /etc/mintunn/tunnels.
	dir := t.TempDir()
	envPath := filepath.Join(dir, "t1.env")
	good := "NAME=\"t1\"\nDEV=\"mt-t1\"\nROLE=\"iran\"\nKIND=\"tcpmux\"\nREMOTE_IP=\"203.0.113.5\"\nPORT=\"24001\"\nSECRET=\"" + sec + "\"\n"
	if err := os.WriteFile(envPath, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(envPath)
	if err != nil {
		t.Fatal(err)
	}
	l4c, err := l4Config(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	wantPin := filepath.Join(dir, "t1.peerpin")
	if l4c.PeerPinPath != wantPin {
		t.Fatalf("PeerPinPath = %q, want %q", l4c.PeerPinPath, wantPin)
	}
}

type chanDev struct {
	rd chan []byte
	wr chan []byte
}

func newChanDev() *chanDev { return &chanDev{rd: make(chan []byte, 32), wr: make(chan []byte, 32)} }
func (d *chanDev) Read(p []byte) (int, error) {
	b, ok := <-d.rd
	if !ok {
		return 0, io.EOF
	}
	return copy(p, b), nil
}
func (d *chanDev) Write(p []byte) (int, error) {
	cp := append([]byte(nil), p...)
	d.wr <- cp
	return len(p), nil
}
func (d *chanDev) Close() error { return nil }

func TestStealthTCPAndWSEndToEnd(t *testing.T) {
	const sec = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, kind := range []string{"stealth-tcp", "stealth-ws"} {
		t.Run(kind, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := ln.Addr().(*net.TCPAddr).Port

			// Direct mode: Kharej is passive listener, Iran dials Kharej.
			kh, err := newRevCarrier(config{kind: kind, role: "kharej", port: port, secret: sec, padding: 16, profile: "eco"})
			if err != nil {
				t.Fatal(err)
			}
			khDev := newChanDev()
			kh.dev = khDev
			defer kh.shutdown()

			ir, err := newRevCarrier(config{kind: kind, role: "iran", remoteIP: "127.0.0.1", port: port, secret: sec, padding: 16, profile: "eco", sni: "cdn.test.local"})
			if err != nil {
				t.Fatal(err)
			}
			irDev := newChanDev()
			ir.dev = irDev
			defer ir.shutdown()

			if kind == "stealth-ws" {
				go func() { _ = kh.serveWSListener(ln, 32) }()
				// Active probe on wrong path must receive 404.
				resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/wrong")
				if err != nil {
					t.Fatalf("http probe failed: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound {
					t.Fatalf("wrong WS path got status %d, want 404", resp.StatusCode)
				}
			} else {
				go func() { _ = kh.serveListener(ln, 32) }()
			}

			go func() { _ = kh.deviceToStreams() }()
			go func() { _ = ir.deviceToStreams() }()
			go func() { _ = ir.dialKharej() }()

			// Wait for at least one stream to register on both sides.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if ir.pickConn(0) != nil && kh.pickConn(0) != nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if ir.pickConn(0) == nil || kh.pickConn(0) == nil {
				t.Fatalf("%s streams did not connect", kind)
			}

			// Minimal valid IPv4 header + payload from Iran -> Kharej and Kharej -> Iran.
			pkt1 := append([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 77, 1, 1, 10, 77, 1, 2}, []byte("hello-stealth-iran-to-kharej")...)
			irDev.rd <- pkt1
			select {
			case got := <-khDev.wr:
				if !bytes.Equal(got, pkt1) {
					t.Fatalf("kharej received %q, want %q", got, pkt1)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s timed out waiting for Iran->Kharej packet", kind)
			}

			pkt2 := append([]byte{0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 10, 77, 1, 2, 10, 77, 1, 1}, []byte("hello-stealth-kharej-to-iran")...)
			khDev.rd <- pkt2
			select {
			case got := <-irDev.wr:
				if !bytes.Equal(got, pkt2) {
					t.Fatalf("iran received %q, want %q", got, pkt2)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("%s timed out waiting for Kharej->Iran packet", kind)
			}
		})
	}
}
