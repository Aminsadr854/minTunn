package tunlisten

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestTunnelIPsRestrictsToPrivateCGNATLinkLocal(t *testing.T) {
	dir := t.TempDir()
	state := `{"tunnels":[
		{"tun_local4":"10.77.1.2"},
		{"tun_local4":"10.77.1.2"},
		{"tun_local4":"172.16.5.2"},
		{"tun_local4":"192.168.99.2"},
		{"tun_local4":"100.64.1.2"},
		{"tun_local4":"169.254.10.2"},
		{"tun_local4":"8.8.8.8"},
		{"tun_local4":"1.1.1.1"},
		{"tun_local4":"127.0.0.1"},
		{"tun_local4":"127.0.0.2"},
		{"tun_local4":"0.0.0.0"},
		{"tun_local4":"224.0.0.1"},
		{"tun_local4":"255.255.255.255"},
		{"tun_local4":"2001:db8::1"},
		{"tun_local4":"not-an-ip"}
	]}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	got := TunnelIPs(dir)
	want := []string{"10.77.1.2", "172.16.5.2", "192.168.99.2", "100.64.1.2", "169.254.10.2"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("TunnelIPs = %v, want %v", got, want)
	}
}

func TestServePreparedReadyRestartsExitedListener(t *testing.T) {
	old := RefreshEvery
	RefreshEvery = 30 * time.Millisecond
	t.Cleanup(func() { RefreshEvery = old })

	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	var starts atomic.Int32
	var readyCalls atomic.Int32
	restarted := make(chan struct{}, 1)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- ServePreparedReady(ctx, port, func() []string { return nil },
			func(lctx context.Context, ln net.Listener) (func(), error) {
				n := starts.Add(1)
				if n == 1 {
					// Simulate an unexpected early listener exit.
					return func() { _ = ln.Close() }, nil
				}
				select {
				case restarted <- struct{}{}:
				default:
				}
				return func() {
					<-lctx.Done()
					_ = ln.Close()
				}, nil
			},
			func() error {
				if starts.Load() < 1 {
					t.Error("ready called before initial bind pass completed")
				}
				readyCalls.Add(1)
				return nil
			},
		)
	}()

	select {
	case <-restarted:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("exited listener was not restarted")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServePreparedReady: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServePreparedReady did not stop")
	}
	if got := readyCalls.Load(); got != 1 {
		t.Fatalf("readyCalls = %d, want 1", got)
	}
}
