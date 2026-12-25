package socks

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The peer stays idle. Invalid fields must be rejected before any socket I/O.
func TestSOCKSRejectsFieldsThatDoNotFitWire(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	long := strings.Repeat("x", 256)
	for _, test := range []struct {
		user, pass, host string
		port             int
	}{
		{"", "", "", 80}, {"", "", long, 80}, {"", "", "host", -1},
		{"", "", "host", 65536}, {long, "p", "host", 80}, {"u", long, "host", 80},
		{"u", "", "host", 80},
	} {
		err := NegotiateWithin(client, test.user, test.pass, test.host, test.port, time.Second)
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("invalid arguments reached proxy I/O: %v", err)
		}
	}
}

func TestNegotiateEncodesIPLiteralsWithNativeATYP(t *testing.T) {
	for _, tc := range []struct {
		name     string
		host     string
		wantATYP byte
		wantLen  int
	}{
		{"ipv4", "192.0.2.9", atypIPv4, 4},
		{"ipv6", "2001:db8::1", atypIPv6, 16},
		{"domain", "example.com", atypHost, 1 + len("example.com")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			gotATYP := make(chan byte, 1)
			go func() {
				var g [3]byte
				if _, err := io.ReadFull(server, g[:]); err != nil {
					return
				}
				_, _ = server.Write([]byte{ver5, authNone})
				var hdr [4]byte
				if _, err := io.ReadFull(server, hdr[:]); err != nil {
					return
				}
				gotATYP <- hdr[3]
				rest := make([]byte, tc.wantLen+2)
				_, _ = io.ReadFull(server, rest)
				_, _ = server.Write([]byte{ver5, repOK, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
			}()
			if err := NegotiateWithin(client, "", "", tc.host, 443, 2*time.Second); err != nil {
				t.Fatalf("NegotiateWithin(%s): %v", tc.host, err)
			}
			if atyp := <-gotATYP; atyp != tc.wantATYP {
				t.Fatalf("ATYP = 0x%02x, want 0x%02x", atyp, tc.wantATYP)
			}
		})
	}
}

func TestHTTPClientHonorsRequestContextCancellation(t *testing.T) {
	// Accept TCP connections but never respond to the SOCKS5 handshake.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()

	client := HTTPClient(ln.Addr().String(), "", "", 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://192.0.2.1:80/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected cancellation error")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("HTTPClient ignored request context cancellation, blocked %v", elapsed)
	}
}

type readErrorConn struct{ net.Conn }

func (readErrorConn) Read([]byte) (int, error) { return 0, net.ErrClosed }

func TestProxyCopyErrorClosesBothDirections(t *testing.T) {
	a, client := net.Pipe()
	b, upstream := net.Pipe()
	defer client.Close()
	defer upstream.Close()
	done := make(chan struct{})
	go func() { defer close(done); RelayTCP(readErrorConn{a}, b, readErrorConn{a}) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reverse copy still blocked after copy error")
	}
}
