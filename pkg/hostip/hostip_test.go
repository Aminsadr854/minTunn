package hostip

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestFetchIPRejectsRedirectsAndPrivateAddresses(t *testing.T) {
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer redir.Close()

	hc := &http.Client{CheckRedirect: noRedirect}
	if got := fetchIP(context.Background(), hc, redir.URL, false); got != "" {
		t.Fatalf("redirect returned IP %q", got)
	}

	for _, body := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.5", "172.16.0.9", "169.254.169.254", "0.0.0.0", "224.0.0.1"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body + "\n"))
		}))
		got := fetchIP(context.Background(), hc, srv.URL, false)
		srv.Close()
		if got != "" {
			t.Fatalf("fetchIP accepted non-public IP %q -> %q", body, got)
		}
	}

	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("198.51.100.42\n"))
	}))
	defer pubSrv.Close()
	if got := fetchIP(context.Background(), hc, pubSrv.URL, false); got != "198.51.100.42" {
		t.Fatalf("fetchIP(public) = %q, want 198.51.100.42", got)
	}
}

func TestLookupPublicReleasesMutexDuringIO(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer srv.Close()

	origServices := Services4
	Services4 = []string{srv.URL}
	ResetCache()
	t.Cleanup(func() {
		Services4 = origServices
		ResetCache()
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = Public4()
	}()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("Public4 did not start HTTP request")
	}

	// ResetCache acquires cache4.Mutex; if Public4 held the mutex during I/O this would deadlock.
	doneReset := make(chan struct{})
	go func() {
		ResetCache()
		close(doneReset)
	}()
	select {
	case <-doneReset:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("cache4 mutex remained locked during network I/O")
	}
	close(release)
	wg.Wait()
}

func TestPathAcceptsNilAddr(t *testing.T) {
	p := Path{Local: netip.MustParseAddr("198.51.100.1"), Peer: netip.MustParseAddr("203.0.113.2")}
	if p.Accepts(nil) {
		t.Fatal("Path with configured Peer accepted nil net.Addr")
	}
	if !p.Accepts(&net.UDPAddr{IP: net.ParseIP("203.0.113.2"), Port: 1234}) {
		t.Fatal("Path rejected matching peer addr")
	}
	var zero Path
	if !zero.Accepts(nil) {
		t.Fatal("zero Path should accept nil addr")
	}
}
