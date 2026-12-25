package socks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func udpEcho(t testing.TB) *net.UDPAddr {
	t.Helper()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, a, err := echo.ReadFromUDP(b)
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], a)
		}
	}()
	return echo.LocalAddr().(*net.UDPAddr)
}

// sharedProxy is a SOCKS5 listener on 127.0.0.1 with its UDP on the same port.
func sharedProxy(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		ln.Close()
		t.Skipf("UDP port %d taken: %v", port, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	u := NewSharedUDP(uc)
	go u.Serve()
	go ServeListenerUDP(ctx, ln, nil, u)
	t.Cleanup(func() { cancel(); uc.Close() })
	return port
}

// associate opens a control connection and returns it with the advertised relay.
func associate(t testing.TB, port int) (net.Conn, *net.UDPAddr) {
	t.Helper()
	tc, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	tc.Write([]byte{ver5, 0x01, authNone})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(tc, greet); err != nil {
		t.Fatal(err)
	}
	tc.Write([]byte{ver5, cmdUDP, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(tc, rep); err != nil || rep[1] != repOK {
		t.Fatalf("UDP ASSOCIATE: %v %x", err, rep)
	}
	return tc, &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
}

func wrap(dst *net.UDPAddr, payload string) []byte {
	dg := []byte{0, 0, 0, atypIPv4}
	dg = append(dg, dst.IP.To4()...)
	dg = binary.BigEndian.AppendUint16(dg, uint16(dst.Port))
	return append(dg, payload...)
}

func roundTrip(t *testing.T, uc *net.UDPConn, dst *net.UDPAddr, payload string) error {
	t.Helper()
	if _, err := uc.Write(wrap(dst, payload)); err != nil {
		return err
	}
	uc.SetReadDeadline(time.Now().Add(2 * time.Second))
	b := make([]byte, 2048)
	n, err := uc.Read(b)
	if err != nil {
		return err
	}
	if got := string(b[10:n]); got != payload {
		return fmt.Errorf("echo = %q, want %q", got, payload)
	}
	return nil
}

// Through a forward only the proxy's own port is reachable, so the relay has
// to be that port, advertised as 0.0.0.0 so the client uses the proxy address.
func TestSharedUDPAdvertisesTheProxyPort(t *testing.T) {
	echo := udpEcho(t)
	port := sharedProxy(t)
	tc, relay := associate(t, port)
	defer tc.Close()
	if !relay.IP.IsUnspecified() || relay.Port != port {
		t.Fatalf("relay = %v, want 0.0.0.0:%d", relay, port)
	}
	uc, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	if err := roundTrip(t, uc, echo, "through-the-proxy-port"); err != nil {
		t.Fatal(err)
	}
}

// Two clients behind the same address (every client behind a forward shares
// the Iran tunnel IP) keep their own associations.
func TestSharedUDPKeepsClientsApart(t *testing.T) {
	echo := udpEcho(t)
	port := sharedProxy(t)
	proxy := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	tc1, _ := associate(t, port)
	tc2, _ := associate(t, port)
	u1, _ := net.DialUDP("udp4", nil, proxy)
	u2, _ := net.DialUDP("udp4", nil, proxy)
	defer u1.Close()
	defer u2.Close()
	if err := roundTrip(t, u1, echo, "one"); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(t, u2, echo, "two"); err != nil {
		t.Fatal(err)
	}
	// Closing the first association drops its client, not the second.
	tc1.Close()
	time.Sleep(100 * time.Millisecond)
	if err := roundTrip(t, u2, echo, "still-two"); err != nil {
		t.Fatalf("second client after the first left: %v", err)
	}
	if err := roundTrip(t, u1, echo, "gone"); err == nil {
		t.Fatal("the closed association still relays")
	}
	tc2.Close()
}

// A sender with no association from its IP gets nothing: not an open reflector.
func TestSharedUDPIgnoresStrangers(t *testing.T) {
	echo := udpEcho(t)
	port := sharedProxy(t)
	tc, _ := associate(t, port) // from 127.0.0.1
	defer tc.Close()
	stranger, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Skip(err)
	}
	defer stranger.Close()
	if err := roundTrip(t, stranger, echo, "x"); err == nil {
		t.Fatal("relayed for a sender without an association")
	}
}

func BenchmarkSharedUDPRoundTrip(b *testing.B) {
	echo := udpEcho(b)
	port := sharedProxy(b)
	ctrl, _ := associate(b, port)
	defer ctrl.Close()
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	frame := wrap(echo, string(make([]byte, 160)))
	reply := make([]byte, len(frame)+1)
	b.SetBytes(160)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := client.Write(frame); err != nil {
			b.Fatal(err)
		}
		if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			b.Fatal(err)
		}
		n, err := client.Read(reply)
		if err != nil || !bytes.Equal(frame, reply[:n]) {
			b.Fatalf("echo: %d bytes, %v", n, err)
		}
	}
}

func TestSharedUDPAlternatingDestinations(t *testing.T) {
	first, second := udpEcho(t), udpEcho(t)
	port := sharedProxy(t)
	ctrl, _ := associate(t, port)
	defer ctrl.Close()
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, dst := range []*net.UDPAddr{first, first, second, first} {
		frame := wrap(dst, "game-data")
		if _, err := client.Write(frame); err != nil {
			t.Fatal(err)
		}
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		var reply [128]byte
		n, err := client.Read(reply[:])
		if err != nil || !bytes.Equal(reply[:n], frame) {
			t.Fatalf("reply for %s: %x, %v", dst, reply[:n], err)
		}
	}
}

func TestSharedUDPBindsDeclaredClientPortAndClaimTimeout(t *testing.T) {
	echo := udpEcho(t)
	port := sharedProxy(t)
	proxy := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}

	// Open two client UDP sockets: declared and unauthorized.
	declared, err := net.DialUDP("udp4", nil, proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer declared.Close()
	wrong, err := net.DialUDP("udp4", nil, proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.Close()

	declaredPort := declared.LocalAddr().(*net.UDPAddr).Port
	tc, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	_, _ = tc.Write([]byte{ver5, 1, authNone})
	var greet [2]byte
	if _, err := io.ReadFull(tc, greet[:]); err != nil {
		t.Fatal(err)
	}
	req := []byte{ver5, cmdUDP, 0x00, atypIPv4, 127, 0, 0, 1}
	req = binary.BigEndian.AppendUint16(req, uint16(declaredPort))
	_, _ = tc.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(tc, rep[:]); err != nil || rep[1] != repOK {
		t.Fatalf("UDP ASSOCIATE with declared port: %x, %v", rep, err)
	}

	// Wrong UDP source port must NOT claim or use the declared association.
	_, _ = wrong.Write(wrap(echo, "hijack"))
	_ = wrong.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	var b [64]byte
	if n, err := wrong.Read(b[:]); err == nil {
		t.Fatalf("wrong UDP source port received reply: %q", b[:n])
	}

	// Declared UDP source port must succeed.
	if err := roundTrip(t, declared, echo, "declared-ok"); err != nil {
		t.Fatalf("declared port roundTrip: %v", err)
	}
}

func TestSharedUDPPendingClaimTimeoutAndNonTCPReject(t *testing.T) {
	oldClaim := udpPendingClaimTimeoutNanos.Swap(int64(150 * time.Millisecond))
	t.Cleanup(func() { udpPendingClaimTimeoutNanos.Store(oldClaim) })

	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	u := NewSharedUDP(uc)

	// Non-*net.TCPAddr control connection must be rejected with reply 0x01.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go u.associate(context.Background(), a, nil, 0)
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	var rep [10]byte
	if _, err := io.ReadFull(b, rep[:]); err != nil || rep[1] != 0x01 {
		t.Fatalf("non-TCP associate reply = %x, %v, want 0x01", rep, err)
	}

	// Unclaimed association must expire after udpPendingClaimTimeout.
	port := sharedProxy(t)
	tc, _ := associate(t, port)
	defer tc.Close()
	_ = tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [1]byte
	if _, err := tc.Read(buf[:]); err == nil {
		t.Fatal("expected unclaimed association control connection to close after claim timeout")
	}
}
