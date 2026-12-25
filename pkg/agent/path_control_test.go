package agent

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"syscall"
	"testing"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/netscore"
	"mintunn/pkg/tunnel"
)

func controlConfig(t *testing.T) catalog.TunnelConfig {
	t.Helper()
	tc := catalog.TunnelConfig{Name: "iran-a", Role: "iran", Method: "tcp", BackupMethod: "tcpmux", Index: 1, LocalIP: "127.54.1.1", RemoteIP: "127.54.2.1", LocalAlternates: []string{"127.54.1.2"}, RemoteAlternates: []string{"127.54.2.2"}, Token: catalog.GenerateToken()}
	if err := tunnel.Normalize(&tc, nil); err != nil {
		t.Fatal(err)
	}
	return tc
}
func controlPort(t *testing.T) int {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 54, 1, 1)})
	if err != nil {
		if runtime.GOOS == "darwin" && errors.Is(err, syscall.EADDRNOTAVAIL) {
			t.Skip("loopback alias 127.54.x.x unavailable on darwin")
		}
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}
func TestControlRepliesRequireConfiguredSourceTokenPathAndFreshChallenge(t *testing.T) {
	tc := controlConfig(t)
	hub := newPathHub(controlPort(t))
	hub.refresh([]catalog.TunnelConfig{tc})
	defer hub.refresh(nil)
	want := tunnel.Selection{Path: 1, Backup: true}
	hub.publish(tc.Name, pathOffer{Active: want, Want: want, Ready: true})
	peer := catalog.PeerConfig(tc)
	p, ok := identity(peer)
	if !ok {
		t.Fatal("identity")
	}
	const off = pathIDSize + pathNonceSize
	var q [pathFrameSize]byte
	copy(q[:], p.id[:])
	rand.Read(q[pathIDSize:off])
	q[off] = p.role
	p.seal(q[:])
	request := func(source string, packet []byte, expect bool) []byte {
		t.Helper()
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(source)}, &net.UDPAddr{IP: net.ParseIP(tc.LocalIP), Port: hub.port})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := c.Write(packet); err != nil {
			t.Fatal(err)
		}
		var b [pathFrameSize + 1]byte
		n, err := c.Read(b[:])
		if expect != (err == nil) {
			t.Fatalf("source %s, got %d, err %v", source, n, err)
		}
		return b[:n]
	}
	first := request(tc.RemoteIP, q[:], true)
	if !p.valid(first) || !bytes.Equal(first[pathIDSize:off], q[pathIDSize:off]) || unpack(first[off+3]) != want {
		t.Fatal("invalid signed status")
	}
	request("127.54.2.9", q[:], false)
	bad := q
	bad[off+1] = 1
	p.seal(bad[:])
	request(tc.RemoteIP, bad[:], false)
	bad = q
	bad[pathBodySize] ^= 1
	request(tc.RemoteIP, bad[:], false)
	bad = q
	bad[off] = 1 - p.role
	p.seal(bad[:])
	request(tc.RemoteIP, bad[:], false)
	rand.Read(q[pathIDSize:off])
	p.seal(q[:])
	second := request(tc.RemoteIP, q[:], true)
	if bytes.Equal(first[pathIDSize:off], second[pathIDSize:off]) {
		t.Fatal("reused challenge")
	}
	weak := peer
	weak.Token = catalog.GenerateToken()
	if h := hub.sampleOne(weak, func() pathIdentity { x, _ := identity(weak); return x }(), 0); h.heard {
		t.Fatal("wrong token accepted")
	}
	hub.refresh(nil)
	if len(hub.listeners) != 0 {
		t.Fatal("obsolete address still listening")
	}
}

func TestPathMonitorSelectsConsistentlyBetterIPAndResistsFlapping(t *testing.T) {
	tc := controlConfig(t)
	now := time.Now()
	var selected tunnel.Selection
	m := &Monitor{Now: func() time.Time { return now }, selection: func(string) tunnel.Selection { return selected }, change: func(_ string, _ catalog.TunnelConfig, s tunnel.Selection) error { selected = s; return nil }, peerOK: func(catalog.TunnelConfig) bool { return true }}
	w := watch{lastOK: now, tried: map[tunnel.Selection]bool{}, bad: map[tunnel.Selection]time.Time{}}
	reports := []pathReport{{heard: true}, {heard: true}}
	run := func(a, b netscore.EndpointScore) {
		reports[0].health = a
		reports[1].health = b
		for i := range reports {
			reports[i].peer = pathOffer{Active: selected, Want: selected, Healthy: true, Ready: true}
		}
		m.decide(tc, &w, reports)
		now = now.Add(checkEvery)
	}
	low := netscore.FromSamples("A", []time.Duration{40 * time.Millisecond, 40 * time.Millisecond, 40 * time.Millisecond}, 3)
	fastLossy := netscore.FromSamples("B", []time.Duration{5 * time.Millisecond}, 3)
	slight := netscore.FromSamples("B", []time.Duration{37 * time.Millisecond, 37 * time.Millisecond, 37 * time.Millisecond}, 3)
	for range 5 {
		run(low, slight)
	}
	if selected.Path != 0 {
		t.Fatal("marginal differences caused switch")
	}
	run(fastLossy, low)
	run(fastLossy, low)
	run(low, slight)
	if selected.Path != 0 {
		t.Fatal("transient degradation caused switch")
	}
	for range 3 {
		run(fastLossy, low)
	}
	if selected.Path != 1 {
		t.Fatal("did not switch to consistently healthier candidate")
	}
	for range 4 {
		run(low, fastLossy)
	}
	if selected.Path != 1 {
		t.Fatal("hold-down ignored")
	}
}

func TestTwoMonitorsCoordinateOverAlternateDuringOneSidedDegradation(t *testing.T) {
	tc := controlConfig(t)
	remote := catalog.PeerConfig(tc)
	remote.Name = "peer-b"
	remote.Index = 37
	cfg := [2]catalog.TunnelConfig{tc, remote}
	now := time.Now()
	port := controlPort(t)
	var mon [2]*Monitor
	var active [2]tunnel.Selection
	var degraded, ready bool
	for i := range mon {
		dir := t.TempDir()
		st, _ := catalog.LoadStore(dir)
		st.Tunnels = []catalog.TunnelConfig{cfg[i]}
		if err := st.Save(); err != nil {
			t.Fatal(err)
		}
		m := NewMonitor(dir)
		mon[i] = m
		m.paths = newPathHub(port)
		t.Cleanup(func() { m.paths.refresh(nil) })
		m.paths.refresh([]catalog.TunnelConfig{cfg[i]})
		m.paths.publish(cfg[i].Name, pathOffer{Healthy: true, Ready: true})
		m.Enabled = func(catalog.TunnelConfig) bool { return true }
		m.Now = func() time.Time { return now.Add(time.Duration(i) * 9 * time.Hour) }
		m.selection = func(string) tunnel.Selection { return active[i] }
		m.change = func(_ string, _ catalog.TunnelConfig, s tunnel.Selection) error { active[i] = s; return nil }
		m.ready = func(catalog.TunnelConfig) bool { return !active[i].Backup || i == 1 || ready }
		m.measure = func(catalog.TunnelConfig) tunnel.PingResult {
			if active[0] != active[1] {
				return tunnel.PingResult{LossPct: 100}
			}
			if degraded && !active[i].Backup && i == 1 {
				return tunnel.PingResult{OK: true, LossPct: 67, RTTMs: 60}
			}
			return tunnel.PingResult{OK: true, RTTMs: 45}
		}
	}
	check := func() {
		for _, m := range mon {
			m.Check()
		}
		now = now.Add(2 * checkEvery)
	}
	check()
	// Both agents measure the primary and alternate over real UDP sockets.
	for i := range mon {
		rep := mon[i].paths.sample(cfg[i])
		if len(rep) != 2 || !rep[0].heard || !rep[1].heard || !rep[1].health.Reachable {
			t.Fatal("configured alternate did not authenticate")
		}
	}
	// Drop the primary control socket on each side. Every subsequent decision
	// must be conveyed through the configured alternate pair.
	for i, m := range mon {
		ip := netip.MustParseAddr(cfg[i].LocalIP)
		m.paths.mu.Lock()
		m.paths.listeners[ip].Close()
		m.paths.mu.Unlock()
	}
	degraded = true
	for n := 0; n < 40 && !active[0].Backup; n++ {
		check()
	}
	if !active[0].Backup || active[1].Backup {
		t.Fatalf("waiting for backup listener: %v", active)
	}
	for range 2 {
		check()
		if active[1].Backup {
			t.Fatal("dialer moved before listener ready")
		}
	}
	ready = true
	for n := 0; n < 4 && active[0] != active[1]; n++ {
		check()
	}
	if active[0] != active[1] || !active[0].Backup {
		t.Fatalf("did not converge: %v", active)
	}
	for range 10 {
		check()
	}
	if active[0] != active[1] || !active[0].Backup {
		t.Fatal("flapped after recovery")
	}
}
func TestControlPortYieldsToBackupAndForwardListeners(t *testing.T) {
	tc := controlConfig(t)
	tc.BackupPort = BenchPort
	if !portNeeded([]catalog.TunnelConfig{tc}, BenchPort) {
		t.Fatal("backup UDP collision not considered")
	}
	tc.BackupPort = 33000
	tc.Ports = []string{"7719=8890"}
	if !portNeeded([]catalog.TunnelConfig{tc}, BenchPort) {
		t.Fatal("forward collision not considered")
	}
	tc.Ports = []string{"9999=7719"}
	if portNeeded([]catalog.TunnelConfig{tc}, BenchPort) {
		t.Fatal("backend target is not a listener conflict")
	}
}

func TestPathMonitorHardeningH1M1H7(t *testing.T) {
	tc := controlConfig(t)
	now := time.Now()
	var selected tunnel.Selection
	switches := 0
	m := &Monitor{
		Now:       func() time.Time { return now },
		selection: func(string) tunnel.Selection { return selected },
		change: func(_ string, _ catalog.TunnelConfig, s tunnel.Selection) error {
			selected = s
			switches++
			return nil
		},
		peerOK: func(catalog.TunnelConfig) bool { return true },
	}
	w := watch{lastOK: now, tried: map[tunnel.Selection]bool{}, bad: map[tunnel.Selection]time.Time{}}

	// H-1: Never proactively optimize when !heard (uncoordinated mode).
	slow := netscore.FromSamples("A", []time.Duration{90 * time.Millisecond, 90 * time.Millisecond, 90 * time.Millisecond}, 3)
	fast := netscore.FromSamples("B", []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}, 3)
	unheard := []pathReport{{heard: false, health: slow}, {heard: false, health: fast}}
	now = now.Add(3 * settle)
	for range 6 {
		m.decide(tc, &w, unheard)
		now = now.Add(checkEvery)
	}
	if switches != 0 || selected.Path != 0 {
		t.Fatalf("proactively switched without peer coordination: switches=%d selected=%+v", switches, selected)
	}

	// H-1: When active path is heard, betterPath must ignore unauthenticated (!heard) candidates.
	if _, ok := betterPath(0, []pathReport{{heard: true, health: slow}, {heard: false, health: fast}}); ok {
		t.Fatal("betterPath preferred unauthenticated ICMP candidate over heard active path")
	}

	// M-1: Single lost probe (33.3% loss) must not fail quality; 50%+ loss does.
	qw := watch{}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for range 5 {
		if !qw.quality(tunnel.Selection{}, tunnel.PingResult{OK: true, RTTMs: 30, LossPct: 33.4}, t0) {
			t.Fatal("single dropped probe of 3 falsely tripped quality")
		}
		t0 = t0.Add(checkEvery)
	}
	// Windowed RTT baseline expires after 20 minutes so peak-hour RTT rise does not cause false failover.
	t0 = t0.Add(12 * time.Minute)
	qw.quality(tunnel.Selection{}, tunnel.PingResult{OK: true, RTTMs: 120, LossPct: 0}, t0)
	t0 = t0.Add(10 * time.Minute) // past 20-minute window: baseline adopts 120ms
	if !qw.quality(tunnel.Selection{}, tunnel.PingResult{OK: true, RTTMs: 220, LossPct: 0}, t0) {
		t.Fatal("windowed baseline did not adapt to peak-hour RTT")
	}

	// H-7: Closed listener is cleaned up from pathHub so refresh() re-binds it.
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	hub := newPathHub(p)
	defer hub.refresh(nil)
	localTC := catalog.TunnelConfig{
		Name: "t-rebind", Role: "iran", Method: "tcp", BackupMethod: "tcpmux",
		Index: 1, LocalIP: "127.0.0.1", RemoteIP: "127.0.0.1", Token: catalog.GenerateToken(),
	}
	hub.refresh([]catalog.TunnelConfig{localTC})
	ip := netip.MustParseAddr("127.0.0.1")
	hub.mu.Lock()
	origConn := hub.listeners[ip]
	hub.mu.Unlock()
	if origConn == nil {
		t.Fatal("listener not bound on 127.0.0.1")
	}
	_ = origConn.Close()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		hub.mu.RLock()
		cur := hub.listeners[ip]
		hub.mu.RUnlock()
		if cur == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	hub.refresh([]catalog.TunnelConfig{localTC})
	hub.mu.RLock()
	rebound := hub.listeners[ip]
	hub.mu.RUnlock()
	if rebound == nil || rebound == origConn {
		t.Fatal("pathHub.refresh did not recover after listener error")
	}
}
