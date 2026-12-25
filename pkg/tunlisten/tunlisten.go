// Package tunlisten keeps listeners on 127.0.0.1 and on the local tunnel IP of
// every tunnel on this server, never on a public address. The built-in proxy
// and the agent's speed responder use it.
package tunlisten

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A forwarded port reaches this server DNATed to its tunnel IP
// (mintunn-kernel: --to-destination <tunnel IP>:<port>), not to 127.0.0.1, so
// a proxy on loopback alone cannot be reached through any tunnel. The proxy
// listens on loopback and on the local tunnel IP of every tunnel on this
// server, and never on a public address.

// RefreshEvery is how often added or removed tunnels are picked up.
var RefreshEvery = 5 * time.Second

func isAllowedTunnelIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsUnspecified() || ip4.IsLoopback() || ip4.IsMulticast() || ip4.Equal(net.IPv4bcast) {
		return false
	}
	if ip4.IsPrivate() || ip4.IsLinkLocalUnicast() {
		return true
	}
	// RFC 6598 CGNAT: 100.64.0.0/10.
	return ip4[0] == 100 && ip4[1]&0xc0 == 64
}

// TunnelIPs returns the local tunnel IPv4 of every tunnel in <dir>/state.json,
// restricted strictly to private, CGNAT, and link-local unicast addresses.
func TunnelIPs(dir string) []string {
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		return nil
	}
	var st struct {
		Tunnels []struct {
			TunLocal4 string `json:"tun_local4"`
		} `json:"tunnels"`
	}
	if json.Unmarshal(b, &st) != nil {
		return nil
	}
	var ips []string
	seen := map[string]bool{}
	for _, t := range st.Tunnels {
		ip := net.ParseIP(strings.TrimSpace(t.TunLocal4)).To4()
		if !isAllowedTunnelIPv4(ip) {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		ips = append(ips, s)
	}
	return ips
}

// Listen binds with IP_FREEBIND where the system has it, so a tunnel IP can be
// bound while its tunnel is down or restarting.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: freebind}
	return lc.Listen(ctx, "tcp4", addr)
}

// ServeAll keeps one listener on 127.0.0.1 and one on each address hosts
// returns, each served by serve, until ctx is cancelled. Only a failure on
// 127.0.0.1 is an error; a tunnel IP that cannot be bound is logged once and
// retried on the next refresh.
func ServeAll(ctx context.Context, port int, hosts func() []string, serve func(context.Context, net.Listener)) error {
	return ServePrepared(ctx, port, hosts, func(lctx context.Context, ln net.Listener) (func(), error) {
		return func() { serve(lctx, ln) }, nil
	})
}

// ServePrepared is ServeAll with synchronous per-listener setup. On a setup
// error it cancels the listener context and closes the newly bound socket.
func ServePrepared(ctx context.Context, port int, hosts func() []string, prepare func(context.Context, net.Listener) (func(), error)) error {
	return ServePreparedReady(ctx, port, hosts, prepare, nil)
}

type activeListener struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// ServePreparedReady is ServePrepared with an optional ready callback invoked
// once after the initial bind pass (starting deterministically with 127.0.0.1)
// completes.
func ServePreparedReady(ctx context.Context, port int, hosts func() []string, prepare func(context.Context, net.Listener) (func(), error), ready func() error) error {
	active := map[string]*activeListener{}
	stopping := map[string]*activeListener{}
	failed := map[string]bool{}
	var wg sync.WaitGroup
	defer func() {
		for _, entry := range active {
			entry.cancel()
		}
		for _, entry := range stopping {
			entry.cancel()
		}
		wg.Wait()
	}()

	refresh := func() error {
		// Reclaim any listener goroutines that exited on their own so they can
		// be restarted cleanly on this pass.
		for h, entry := range active {
			select {
			case <-entry.done:
				entry.cancel()
				delete(active, h)
			default:
			}
		}
		for h, entry := range stopping {
			select {
			case <-entry.done:
				entry.cancel()
				delete(stopping, h)
			default:
			}
		}

		want := map[string]bool{"127.0.0.1": true}
		var others []string
		for _, h := range hosts() {
			if h == "" || want[h] {
				continue
			}
			want[h] = true
			others = append(others, h)
		}
		slices.Sort(others)
		order := make([]string, 0, 1+len(others))
		order = append(order, "127.0.0.1")
		order = append(order, others...)

		for h, entry := range active {
			if !want[h] {
				entry.cancel()
				stopping[h] = entry
				delete(active, h)
				log.Printf("stopped listening on %s:%d", h, port)
			}
		}
		for h := range failed {
			if !want[h] {
				delete(failed, h)
			}
		}
		for _, h := range order {
			if active[h] != nil || stopping[h] != nil {
				continue
			}
			ln, err := Listen(ctx, net.JoinHostPort(h, strconv.Itoa(port)))
			if err != nil {
				if h == "127.0.0.1" {
					return err
				}
				if !failed[h] {
					failed[h] = true
					log.Printf("cannot listen on %s:%d: %v", h, port, err)
				}
				continue
			}
			lctx, cancel := context.WithCancel(ctx)
			run, err := prepare(lctx, ln)
			if err != nil {
				cancel()
				_ = ln.Close()
				if h == "127.0.0.1" {
					return err
				}
				if !failed[h] {
					failed[h] = true
					log.Printf("cannot listen on %s:%d: %v", h, port, err)
				}
				continue
			}
			delete(failed, h)
			done := make(chan struct{})
			active[h] = &activeListener{cancel: cancel, done: done}
			wg.Go(func() {
				defer close(done)
				defer cancel()
				run()
			})
			log.Printf("listening on %s:%d", h, port)
		}
		return nil
	}

	if err := refresh(); err != nil {
		return err
	}
	if ready != nil {
		if err := ready(); err != nil {
			return err
		}
	}
	t := time.NewTicker(RefreshEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			_ = refresh()
		}
	}
}

// ListenPacket is Listen for UDP.
func ListenPacket(ctx context.Context, addr string) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: freebind}
	return lc.ListenPacket(ctx, "udp4", addr)
}
