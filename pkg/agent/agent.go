// Package agent is the background service (mintunn agent) that runs on both
// servers next to the tunnels: it serves the tunnel benchmark responder, relays
// Telegram traffic from Iran servers through Kharej servers, sends Telegram
// alerts, and switches tunnels with a backup method when both passive and
// active data probes confirm the primary is down.
package agent

import (
	"context"
	"log"
	"net"
	"reflect"
	"strings"
	"sync"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/notify"
	"mintunn/pkg/speedtest"
	"mintunn/pkg/tgrelay"
	"mintunn/pkg/tunlisten"
	"mintunn/pkg/tunnel"
)

// BenchPort is where the benchmark responder listens, on the tunnel IPs and
// 127.0.0.1 only.
const BenchPort = 7719

const (
	checkEvery = 5 * time.Second
	downAfter  = 45 * time.Second
	settle     = 40 * time.Second
	retryEvery = time.Hour
)

// Monitor decides failover switches. Its hooks are replaced in tests.
type Monitor struct {
	StoreDir string
	Now      func() time.Time
	Probe    func(ip string) bool
	// ActiveProbe sends a real test payload through the tunnel before
	// declaring it down, so an idle tunnel is not mistaken for a broken one.
	ActiveProbe  func(tc catalog.TunnelConfig) bool
	Links        func(name string) int
	Enabled      func(tc catalog.TunnelConfig) bool
	OnBackup     func(name string) bool
	Switch       func(storeDir string, tc catalog.TunnelConfig, backup bool) error
	Switched     func(tc catalog.TunnelConfig, backup bool, why string)
	QuotaReached func(tc catalog.TunnelConfig, usedBytes, limitBytes uint64)
	Traffic      func(name string) (rx, tx uint64)
	ApplyProfile func(storeDir string, tc catalog.TunnelConfig, tier string) error
	CanHyper     func() bool

	paths          *pathHub
	selection      func(string) tunnel.Selection
	change         func(string, catalog.TunnelConfig, tunnel.Selection) error
	ready          func(catalog.TunnelConfig) bool
	measure        func(catalog.TunnelConfig) tunnel.PingResult
	switchedMu     sync.Mutex
	peerOK         func(catalog.TunnelConfig) bool
	state          map[string]*watch
	autoState      map[string]*autoWatch
	lastCheckpoint time.Time
}

type watch struct {
	unreadySince                   time.Time
	fallbackCursor                 int
	healthySince                   time.Time
	fallback                       bool
	bad                            map[tunnel.Selection]time.Time
	baseline                       float64
	baselineAt                     time.Time
	nextBaseline                   float64
	measured                       tunnel.Selection
	badSamples                     int
	activateFails                  int
	retrying                       bool
	config                         catalog.TunnelConfig
	lastOK, lastSwitch, lastChoice time.Time
	lastRetry                      time.Time
	want                           tunnel.Selection
	contender, votes               int
	tried                          map[tunnel.Selection]bool
}

func NewMonitor(storeDir string) *Monitor {
	return &Monitor{
		StoreDir:    storeDir,
		paths:       newPathHub(BenchPort),
		selection:   tunnel.ActiveSelection,
		change:      tunnel.SwitchEnabledPath,
		ready:       tunnel.FailoverReady,
		measure:     tunnel.MeasureFailover,
		Now:         time.Now,
		Probe:       ping,
		ActiveProbe: tunnel.ProbeAlive,
		Links:       tunnel.L4Links,
		Enabled:     enabled,
		OnBackup:    tunnel.OnBackup,
		Switch:      tunnel.SwitchMethod,
		state:       map[string]*watch{},
	}
}

func ping(ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsUnspecified() {
		return false
	}
	_, err := tunnel.Run("ping", "-n", "-c", "1", "-W", "1", "-q", "--", parsed.String())
	return err == nil
}

func pingDev(dev, ip string) bool {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsUnspecified() {
		return false
	}
	if dev == "" {
		return ping(parsed.String())
	}
	_, err := tunnel.Run("ping", "-n", "-I", dev, "-c", "1", "-W", "1", "-q", "--", parsed.String())
	return err == nil
}

func enabled(tc catalog.TunnelConfig) bool {
	out, _ := tunnel.Run("systemctl", "is-enabled", "--", tunnel.Unit(tc))
	return strings.TrimSpace(out) == "enabled"
}

// Check refreshes the control allowlist before testing the configured paths.
func (m *Monitor) Check() {
	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return
	}
	now := m.Now()
	var enabled []catalog.TunnelConfig
	seen := map[string]bool{}
	for _, tc := range st.Tunnels {
		if seen[tc.Name] {
			continue
		}
		eff := tunnel.Effective(tc)
		if (tc.BackupMethod == "" && tc.PathCount() <= 1) || (!eff.InterfaceLess() && eff.TunRemote4 == "") || !m.Enabled(tc) {
			continue
		}
		seen[tc.Name] = true
		enabled = append(enabled, tc)
		if w := m.state[tc.Name]; w == nil || !reflect.DeepEqual(w.config, tc) {
			m.state[tc.Name] = &watch{config: tc, lastOK: now, lastRetry: now, bad: map[tunnel.Selection]time.Time{}, want: m.current(tc.Name), tried: map[tunnel.Selection]bool{}}
		}
	}
	for n := range m.state {
		if !seen[n] {
			delete(m.state, n)
		}
	}
	if m.paths != nil {
		if portNeeded(st.Tunnels, m.paths.port) {
			m.paths.refresh(nil)
		} else {
			m.paths.refresh(enabled)
		}
	}
	var wg sync.WaitGroup
	limit := make(chan struct{}, 8)
	for _, tc := range enabled {
		w := m.state[tc.Name]
		limit <- struct{}{}
		wg.Go(func() { defer func() { <-limit }(); m.checkPaths(tc, w) })
	}
	wg.Wait()
	m.CheckQuotas()
	m.CheckAutoProfiles()
}

// CheckQuotas checkpoints tunnel traffic periodically and automatically stops
// any tunnel that reached its configured QuotaGB (unless manually overridden).
func (m *Monitor) CheckQuotas() {
	st, err := catalog.LoadStore(m.StoreDir)
	if err != nil {
		return
	}
	now := m.Now()
	doCheckpoint := now.Sub(m.lastCheckpoint) >= 30*time.Second
	if doCheckpoint {
		m.lastCheckpoint = now
	}
	seenQuota := map[string]bool{}
	for _, tc := range st.Tunnels {
		if seenQuota[tc.Name] {
			continue
		}
		seenQuota[tc.Name] = true
		if doCheckpoint {
			_ = tunnel.CheckpointTraffic(tc.Name)
		}
		if tc.QuotaGB <= 0 || tc.QuotaOverride {
			continue
		}
		tripped, used, limit, err := tunnel.EnforceQuota(st, tc.Name)
		if err != nil {
			log.Printf("%s: quota enforcement error: %v", tc.Name, err)
		}
		if tripped {
			log.Printf("%s: traffic quota reached (%d / %d bytes); tunnel stopped", tc.Name, used, limit)
			if m.QuotaReached != nil {
				m.QuotaReached(tc, used, limit)
			}
		}
	}
}

func layer4(method string) bool {
	m, ok := catalog.LookupMethod(method)
	return ok && m.L4()
}

func (m *Monitor) alive(tc catalog.TunnelConfig, l4 bool) bool {
	if l4 {
		return m.Links(tc.Name) > 0
	}
	eff := tunnel.Effective(tc)
	if m.Probe == nil || reflect.ValueOf(m.Probe).Pointer() == reflect.ValueOf(ping).Pointer() {
		return pingDev(tunnel.Dev(tc.Name), eff.TunRemote4)
	}
	return m.Probe(eff.TunRemote4)
}

func benchTokenForAddr(storeDir string, addr net.Addr) string {
	var host string
	if tcpAddr, ok := addr.(*net.TCPAddr); ok && tcpAddr.IP != nil {
		host = tcpAddr.IP.String()
	} else if addr != nil {
		if h, _, err := net.SplitHostPort(addr.String()); err == nil {
			host = h
		}
	}
	if st, err := catalog.LoadStore(storeDir); err == nil && st != nil {
		if host != "" {
			for _, tc := range st.Tunnels {
				eff := tunnel.Effective(tc)
				if eff.TunLocal4 == host && tc.Token != "" {
					return tc.Token
				}
			}
		}
		if st.PanelCode != "" {
			return st.PanelCode
		}
	}
	// Never fall back to an unauthenticated responder on unknown addresses.
	return catalog.GenerateToken()
}

// Run serves the benchmark responder, the Telegram relay for Iran peers,
// Telegram alerts, and failover checks until ctx ends.
func Run(ctx context.Context, storeDir string) {
	go func() {
		backoff := time.Second
		for {
			start := time.Now()
			err := tunlisten.ServeAll(ctx, BenchPort, func() []string { return tunlisten.TunnelIPs(storeDir) }, func(lctx context.Context, ln net.Listener) {
				token := benchTokenForAddr(storeDir, ln.Addr())
				_, stop := speedtest.ServeListenerWithToken(ln, token)
				<-lctx.Done()
				stop()
			})
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Printf("benchmark responder: %v (retrying in %v)", err, backoff)
			}
			if time.Since(start) > 30*time.Second {
				backoff = time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 30*time.Second)
		}
	}()
	go tgrelay.ServeTunnels(ctx, func() []tgrelay.Tunnel { return relayTunnels(storeDir) })

	m := NewMonitor(storeDir)
	defer m.paths.refresh(nil)
	n := notify.New(storeDir, func(tc catalog.TunnelConfig) bool {
		eff := tunnel.Effective(tc)
		if eff.InterfaceLess() {
			return tunnel.L4Links(tc.Name) > 0
		}
		return eff.TunRemote4 == "" || pingDev(tunnel.Dev(tc.Name), eff.TunRemote4)
	}, enabled)
	m.Switched = n.Failover
	m.QuotaReached = n.QuotaAlert
	go n.Run(ctx)
	t := time.NewTicker(checkEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check()
		}
	}
}

func relayTunnels(storeDir string) []tgrelay.Tunnel {
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		return nil
	}
	var out []tgrelay.Tunnel
	seen := map[string]bool{}
	for _, tc := range st.Tunnels {
		if seen[tc.Name] || tc.Role != "kharej" || tc.Token == "" {
			continue
		}
		seen[tc.Name] = true
		eff := tunnel.Effective(tc)
		if eff.InterfaceLess() {
			out = append(out, tgrelay.Tunnel{Name: tc.Name, BindIP: "127.0.0.1", Token: tc.Token})
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(eff.TunLocal4)).To4()
		if ip == nil {
			continue
		}
		out = append(out, tgrelay.Tunnel{Name: tc.Name, BindIP: ip.String(), Token: tc.Token})
	}
	return out
}
