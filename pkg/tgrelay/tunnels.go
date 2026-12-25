package tgrelay

import (
	"context"
	"log"
	"net"
	"strconv"
	"time"

	"mintunn/pkg/tunlisten"
)

// RefreshEvery is how often ServeTunnels checks for added or removed tunnels.
var RefreshEvery = 5 * time.Second

// Tunnel describes one Kharej tunnel that may carry Telegram traffic from its
// Iran peer. BindIP is TunLocal4 for L3/L2 tunnels, or "127.0.0.1" for L4.
type Tunnel struct {
	Name   string
	BindIP string
	Token  string
}

type running struct {
	cancel context.CancelFunc
	port   int
	done   <-chan struct{}
}

// listenTunnel wraps tunlisten.Listen so tests can inject listeners.
var listenTunnel = tunlisten.Listen

// ServeTunnels keeps a Telegram relay listener open for every Kharej tunnel
// returned by list.
func ServeTunnels(ctx context.Context, list func() []Tunnel) {
	active := map[Tunnel]running{}
	defer func() {
		for _, r := range active {
			r.cancel()
		}
	}()
	refresh := func() {
		want := map[Tunnel]bool{}
		for _, t := range list() {
			if t.Token != "" && t.BindIP != "" {
				want[t] = true
			}
		}
		for t, r := range active {
			exited := false
			select {
			case <-r.done:
				exited = true
			default:
			}
			if !want[t] || exited {
				r.cancel()
				delete(active, t)
			}
		}
		for t := range want {
			if _, ok := active[t]; ok {
				continue
			}
			lctx, cancel := context.WithCancel(ctx)
			port, done, err := serveOnFreePort(lctx, t)
			if err != nil {
				cancel()
				log.Printf("telegram relay for %s: %v", t.Name, err)
				continue
			}
			active[t] = running{cancel: cancel, port: port, done: done}
		}
	}
	refresh()
	tk := time.NewTicker(RefreshEvery)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			refresh()
		}
	}
}

func serveOnFreePort(ctx context.Context, t Tunnel) (int, <-chan struct{}, error) {
	var lastErr error
	for _, p := range Ports(t.Token) {
		addr := net.JoinHostPort(t.BindIP, strconv.Itoa(p))
		ln, err := listenTunnel(ctx, addr)
		if err != nil {
			lastErr = err
			continue
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = Serve(ctx, ln)
		}()
		return p, done, nil
	}
	return 0, nil, lastErr
}
