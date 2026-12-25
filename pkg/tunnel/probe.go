package tunnel

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/speedtest"
)

const (
	agentBenchPort = 7719
)

// PingResult holds the measured latency and jitter of a tunnel.
type PingResult struct {
	OK       bool    `json:"ok"`
	RTTMs    float64 `json:"rtt_ms"`
	JitterMs float64 `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`
	Probe    string  `json:"probe,omitempty"` // "tunnel-echo", "icmp", "l4-stream", "l4-tcp"
}

// ProbeAlive actively sends test data through tc and verifies whether data
// comes back. It is called before declaring an idle tunnel disconnected or
// triggering failover.
func ProbeAlive(tc catalog.TunnelConfig) bool {
	eff := Effective(tc)
	st := GetStatus(eff)
	if st.Service != "active" {
		return false
	}
	rxBefore, _ := TrafficTotal(tc.Name)

	if eff.InterfaceLess() {
		if probeL4Echo(tc.Name, 3*time.Second) {
			return true
		}
		if L4Links(tc.Name) > 0 {
			return true
		}
		rxAfter, _ := TrafficTotal(tc.Name)
		return rxAfter > rxBefore
	}

	// L3 / L2 tunnel: wake up idle carrier / ARP / WireGuard endpoint first.
	dev := Dev(tc.Name)
	if eff.TunRemote4 != "" {
		wakeTunnel(eff.TunRemote4)
		if _, _, _, ok := probeTCPEcho(net.JoinHostPort(eff.TunRemote4, strconv.Itoa(agentBenchPort)), eff.Token, 2, 1500*time.Millisecond); ok {
			return true
		}
		if res := pingIP(eff.TunRemote4, false, dev, 3, 1500*time.Millisecond); res.OK {
			return true
		}
	}
	if eff.CarrierRemote6 != "" {
		if res := pingIP(eff.CarrierRemote6, true, dev, 3, 1500*time.Millisecond); res.OK {
			return true
		}
	}
	rxAfter, _ := TrafficTotal(tc.Name)
	return rxAfter > rxBefore
}

// MeasurePing measures the live RTT and Jitter of tc, preferring real ICMP
// echo so the panel's tunnel status badges report genuine ICMP latency and loss.
func MeasurePing(tc catalog.TunnelConfig) PingResult {
	eff := Effective(tc)
	st := GetStatus(eff)
	if !st.Up() {
		return PingResult{LossPct: 100}
	}
	return measurePingFor(eff)
}

func isTCPDialableL4(method string) bool {
	switch method {
	case "tcp", "tcpmux", "ws", "wsmux", "wss", "wssmux", "stealth-tcp", "stealth-ws":
		return true
	}
	return false
}

func measurePingFor(eff catalog.TunnelConfig) PingResult {
	if eff.InterfaceLess() {
		target := eff.RemoteIP
		if ip := net.ParseIP(strings.TrimSpace(target)); ip == nil || ip.IsUnspecified() {
			target = readL4PeerIP(eff.Name)
		}
		if res, ok := pingTarget(target, "", 1200*time.Millisecond); ok {
			return res
		}
		if rtt, jit, loss, ok := measureL4Probe(eff.Name, 3, 1200*time.Millisecond); ok {
			return PingResult{OK: true, RTTMs: rtt, JitterMs: jit, LossPct: loss, Probe: "l4-stream"}
		}
		if ip := net.ParseIP(strings.TrimSpace(eff.RemoteIP)); ip != nil && !ip.IsUnspecified() && eff.Port > 0 && isTCPDialableL4(eff.Method) {
			if rtt, jit, loss, ok := probeTCPConnect(net.JoinHostPort(ip.String(), strconv.Itoa(eff.Port)), 3, 1200*time.Millisecond); ok {
				return PingResult{OK: true, RTTMs: rtt, JitterMs: jit, LossPct: loss, Probe: "l4-tcp"}
			}
		}
		return PingResult{LossPct: 100}
	}
	dev := ""
	if validName(eff.Name) {
		dev = Dev(eff.Name)
	}
	if res, ok := pingTarget(eff.TunRemote4, dev, 1000*time.Millisecond); ok {
		return res
	}
	if res, ok := pingTarget(eff.CarrierRemote6, dev, 1000*time.Millisecond); ok {
		return res
	}
	if eff.TunRemote4 != "" {
		if rtt, jit, loss, ok := probeTCPEcho(net.JoinHostPort(eff.TunRemote4, strconv.Itoa(agentBenchPort)), eff.Token, 3, 1000*time.Millisecond); ok {
			return PingResult{OK: true, RTTMs: rtt, JitterMs: jit, LossPct: loss, Probe: "tunnel-echo"}
		}
	}
	return PingResult{LossPct: 100}
}

func pingTarget(raw, device string, wait time.Duration) (PingResult, bool) {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.IsUnspecified() {
		return PingResult{}, false
	}
	res := pingIP(ip.String(), ip.To4() == nil, device, 3, wait)
	return res, res.OK
}

func readL4PeerIP(name string) string {
	if !validName(name) {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(L4Dir, Dev(name), "peer_ip"))
	if err != nil {
		return ""
	}
	ip := net.ParseIP(strings.TrimSpace(string(b)))
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func wakeTunnel(ip string) {
	c, err := net.DialTimeout("udp4", net.JoinHostPort(ip, strconv.Itoa(agentBenchPort)), 200*time.Millisecond)
	if err == nil {
		_, _ = c.Write([]byte{0})
		_ = c.Close()
	}
}

func probeTCPEcho(addr, token string, count int, timeout time.Duration) (rttMs, jitterMs, lossPct float64, ok bool) {
	n := max(count, 1)
	ctx, cancel := context.WithTimeout(context.Background(), timeout*time.Duration(n))
	defer cancel()
	samples, _ := speedtest.EchoRTTsLiveAuth(ctx, addr, token, n, nil)
	if len(samples) == 0 {
		return 0, 0, 100, false
	}
	avg, jit := statsFloat(samples)
	return avg, jit, 100 * (1 - float64(len(samples))/float64(n)), true
}

func probeTCPConnect(addr string, count int, timeout time.Duration) (rttMs, jitterMs, lossPct float64, ok bool) {
	var samples []float64
	lost := 0
	for i := 0; i < max(count, 1); i++ {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			lost++
			continue
		}
		samples = append(samples, float64(time.Since(t0).Microseconds())/1000.0)
		_ = c.Close()
	}
	if len(samples) == 0 {
		return 0, 0, 100, false
	}
	avg, jit := statsFloat(samples)
	loss := float64(lost) * 100 / float64(len(samples)+lost)
	return avg, jit, loss, true
}

func probeL4Echo(name string, timeout time.Duration) bool {
	_, _, _, ok := measureL4Probe(name, 1, timeout)
	return ok
}

func measureL4Probe(name string, count int, timeout time.Duration) (rttMs, jitterMs, lossPct float64, ok bool) {
	sock := filepath.Join(L4Dir, Dev(name), "probe.sock")
	var samples []float64
	for i := 0; i < max(count, 1); i++ {
		c, err := net.DialTimeout("unix", sock, timeout)
		if err != nil {
			break
		}
		_ = c.SetDeadline(time.Now().Add(timeout))
		var resp struct {
			OK    bool    `json:"ok"`
			RTTMs float64 `json:"rtt_ms"`
		}
		err = json.NewDecoder(c).Decode(&resp)
		_ = c.Close()
		if err == nil && resp.OK && resp.RTTMs > 0 {
			samples = append(samples, resp.RTTMs)
		}
	}
	if len(samples) == 0 {
		return 0, 0, 100, false
	}
	avg, jit := statsFloat(samples)
	return avg, jit, 100 * (1 - float64(len(samples))/float64(max(count, 1))), true
}

var (
	pingLossRE = regexp.MustCompile(`([0-9.]+)% packet loss`)
	pingRttRE  = regexp.MustCompile(`=\s*([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)\s*ms`)
)

func pingIP(ip string, v6 bool, device string, count int, wait time.Duration) PingResult {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsUnspecified() {
		return PingResult{LossPct: 100}
	}
	args := []string{"-n"}
	if v6 {
		args = append([]string{"-6"}, args...)
	}
	if device != "" {
		args = append(args, "-I", device)
	}
	args = append(args, "-c", strconv.Itoa(max(count, 1)), "-i", "0.2", "-W", strconv.Itoa(max(int(wait.Seconds()), 1)), "-q", "--", parsed.String())
	return pingResult(args)
}

func pingDevice(ip, device string) PingResult {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsUnspecified() {
		return PingResult{LossPct: 100}
	}
	return pingResult([]string{"-4", "-n", "-I", device, "-c", "3", "-i", "0.2", "-w", "2", "-q", "--", parsed.String()})
}

func pingResult(args []string) PingResult {
	out, _ := Run("ping", args...)
	if out == "" {
		return PingResult{LossPct: 100}
	}
	loss := 100.0
	if m := pingLossRE.FindStringSubmatch(out); len(m) == 2 {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			loss = v
		}
	}
	if loss >= 100 {
		return PingResult{LossPct: 100}
	}
	res := PingResult{OK: true, LossPct: loss, Probe: "icmp"}
	if m := pingRttRE.FindStringSubmatch(out); len(m) == 5 {
		res.RTTMs, _ = strconv.ParseFloat(m[2], 64)
		res.JitterMs, _ = strconv.ParseFloat(m[4], 64)
	}
	return res
}

func statsFloat(samples []float64) (avg, jitter float64) {
	if len(samples) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, s := range samples {
		sum += s
	}
	avg = math.Round((sum/float64(len(samples)))*10) / 10
	if len(samples) > 1 {
		diff := 0.0
		for i := 1; i < len(samples); i++ {
			diff += math.Abs(samples[i] - samples[i-1])
		}
		jitter = math.Round((diff/float64(len(samples)-1))*10) / 10
	}
	return avg, jitter
}
