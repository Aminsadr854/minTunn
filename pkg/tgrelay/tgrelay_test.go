package tgrelay

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestServeAllowlistAndDialTarget(t *testing.T) {
	// Echo upstream server representing api.telegram.org:443.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()

	origDial := dialTarget
	dialTarget = func(ctx context.Context, target string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	}
	t.Cleanup(func() { dialTarget = origDial })

	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = Serve(ctx, relayLn) }()

	route := Route{Name: "ir-1", Network: "tcp", Addr: relayLn.Addr().String()}

	// Only api.telegram.org:443 succeeds end-to-end.
	c, err := DialTarget(ctx, route, "api.telegram.org:443")
	if err != nil {
		t.Fatalf("DialTarget(api.telegram.org:443): %v", err)
	}
	msg := "ping-api.telegram.org:443"
	if _, err := io.WriteString(c, msg); err != nil {
		c.Close()
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		c.Close()
		t.Fatal(err)
	}
	c.Close()
	if string(buf) != msg {
		t.Fatalf("echo=%q want %q", buf, msg)
	}

	// Third-party/CDN/GitHub/internal targets are rejected both client-side and server-side (403).
	for _, bad := range []string{
		"127.0.0.1:22",
		"169.254.169.254:80",
		"evil.example.com:443",
		"raw.githubusercontent.com:443",
		"github.com:443",
		"cdn.jsdelivr.net:443",
		"i.imgur.com:443",
		"api.telegram.org:80",
	} {
		if _, err := DialTarget(ctx, route, bad); err == nil {
			t.Fatalf("DialTarget accepted disallowed target %q", bad)
		}
		rawConn, err := net.Dial("tcp", relayLn.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(rawConn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", bad, bad)
		resp, err := http.ReadResponse(bufio.NewReader(rawConn), &http.Request{Method: http.MethodConnect})
		rawConn.Close()
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("server response for %q = (%v, %v), want 403", bad, resp, err)
		}
	}
}

func TestOversizedConnectHeaderRejected(t *testing.T) {
	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = Serve(ctx, relayLn) }()

	c, err := net.Dial("tcp", relayLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = fmt.Fprintf(c, "CONNECT api.telegram.org:443 HTTP/1.1\r\nHost: api.telegram.org:443\r\nX-Pad: %s\r\n\r\n", strings.Repeat("A", maxConnectHeaderLen+1024))
	var b [64]byte
	n, err := c.Read(b[:])
	if n > 0 || err == nil {
		t.Fatalf("oversized CONNECT was not closed cleanly: n=%d data=%q err=%v", n, b[:n], err)
	}
}

func TestRelayClosesImmediatelyOnContextCancel(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	origDial := dialTarget
	dialTarget = func(ctx context.Context, target string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	}
	t.Cleanup(func() { dialTarget = origDial })

	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = Serve(ctx, relayLn) }()

	route := Route{Name: "ir-1", Network: "tcp", Addr: relayLn.Addr().String()}
	c, err := Dial(ctx, route)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Cancel server ctx; active relay connection must close immediately.
	cancel()
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var b [1]byte
	if _, err := c.Read(b[:]); err == nil {
		t.Fatal("active relay stayed open after ctx cancel")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("active relay timed out instead of closing immediately on ctx cancel")
	}
}

func TestServeTunnelsRestartsExitedListenerAndNoLoopbackMirror(t *testing.T) {
	origListen := listenTunnel
	origRefresh := RefreshEvery
	RefreshEvery = 30 * time.Millisecond
	t.Cleanup(func() {
		listenTunnel = origListen
		RefreshEvery = origRefresh
	})

	var mu sync.Mutex
	var boundAddrs []string
	var listeners []net.Listener
	listenTunnel = func(ctx context.Context, addr string) (net.Listener, error) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		mu.Lock()
		boundAddrs = append(boundAddrs, addr)
		listeners = append(listeners, ln)
		mu.Unlock()
		return ln, nil
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tun := Tunnel{Name: "kh1", BindIP: "10.77.1.2", Token: "tok-restart-test"}
	go ServeTunnels(ctx, func() []Tunnel { return []Tunnel{tun} })

	// Wait for first listener.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(listeners)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if len(listeners) == 0 {
		mu.Unlock()
		t.Fatal("ServeTunnels did not bind listener")
	}
	// Verify no 127.0.0.1 mirror was bound when BindIP is 10.77.1.2.
	for _, a := range boundAddrs {
		if strings.HasPrefix(a, "127.0.0.1:") {
			mu.Unlock()
			t.Fatalf("unexpected loopback mirror bind: %s", a)
		}
	}
	first := listeners[0]
	mu.Unlock()

	// Unexpectedly close the first listener; ServeTunnels must restart it on next refresh.
	_ = first.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(listeners)
		mu.Unlock()
		if n >= 2 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("ServeTunnels did not restart unexpectedly exited listener")
}
