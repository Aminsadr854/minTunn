// Package health runs the installation diagnostics shown by the CLI's Health
// Check and the web panel. Ported from BackPack's Manage → Health Check
// (internal/manage/health) by Amin Mohammadi (AminMGMT), AGPL-3.0:
// https://github.com/AminMGMT/BackPack — see NOTICE. The checks are minTunn's
// own: its services, interfaces and tunnel methods.
package health

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/localproxy"
	"mintunn/pkg/tunnel"
	"mintunn/pkg/version"
)

// Level is how a diagnostic turned out.
type Level int

const (
	OK Level = iota
	Warn
	Fail
	Info
)

func (l Level) String() string {
	switch l {
	case OK:
		return "ok"
	case Warn:
		return "warn"
	case Fail:
		return "fail"
	case Info:
		return "info"
	default:
		return "unknown"
	}
}

func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Check is one diagnostic line: what was tested, how it went, and — when it
// went badly — what to do about it.
type Check struct {
	Group  string `json:"group"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
	Level  Level  `json:"level"`
}

// HumanBytes formats a byte count with binary units.
func HumanBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// MethodLabel names the transport as the menus show it: frp+, rev+ or direct+ for carrier/L4 tunnels.
func MethodLabel(t catalog.TunnelConfig) string {
	if catalog.IsL4(t.Method) {
		if t.DirectL4 {
			return "direct+" + t.Method
		}
		return t.Method
	}
	if !t.Reverse {
		return t.Method
	}
	if m, ok := catalog.LookupMethod(t.Method); ok && !m.Crypt() && m.Name != "wireguard" {
		return "frp+" + t.Method
	}
	return "rev+" + t.Method
}

// Run executes every diagnostic for the installation whose state lives in storeDir.
func Run(storeDir string) []Check {
	var out []Check
	out = append(out, systemChecks()...)
	out = append(out, serviceChecks(storeDir)...)
	out = append(out, tunnelChecks(storeDir)...)
	return out
}

func sysctlValue(key string) string {
	b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(key, ".", "/"))
	if err != nil {
		return ""
	}
	return strings.Join(strings.Fields(string(b)), " ")
}

func systemChecks() []Check {
	const g = "System"
	out := []Check{{Group: g, Name: "minTunn version", Level: Info, Detail: version.Version}}

	for _, bin := range []string{"/usr/local/bin/mintunn", "/usr/local/bin/mintunn-engine", "/usr/local/lib/mintunn/mintunn-kernel"} {
		if fi, err := os.Stat(bin); err != nil {
			out = append(out, Check{Group: g, Name: "Binary", Level: Fail, Detail: "missing: " + bin, Fix: "run the installer again"})
		} else if fi.Mode().Perm()&0o111 == 0 {
			out = append(out, Check{Group: g, Name: "Binary", Level: Fail, Detail: bin, Fix: "chmod +x " + bin})
		}
	}
	if os.Geteuid() == 0 {
		out = append(out, Check{Group: g, Name: "Root privileges", Level: OK, Detail: "running as root"})
	} else {
		out = append(out, Check{Group: g, Name: "Root privileges", Level: Fail, Detail: "not root", Fix: "run: sudo mintunn"})
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		out = append(out, Check{Group: g, Name: "systemd", Level: OK, Detail: "available"})
	} else {
		out = append(out, Check{Group: g, Name: "systemd", Level: Fail, Detail: "systemctl not found", Fix: "minTunn needs systemd"})
	}

	if v := sysctlValue("net.ipv4.tcp_congestion_control"); v == "bbr" {
		out = append(out, Check{Group: g, Name: "Congestion control", Level: OK, Detail: "bbr"})
	} else if v != "" {
		out = append(out, Check{Group: g, Name: "Congestion control", Level: Warn, Detail: v + " (bbr gives better throughput)", Fix: "run Optimize from the main menu"})
	}
	if v := sysctlValue("net.core.default_qdisc"); v != "" && v != "fq" {
		out = append(out, Check{Group: g, Name: "Queue discipline", Level: Warn, Detail: v + " (fq pairs with bbr)", Fix: "run Optimize from the main menu"})
	}
	if v := sysctlValue("net.core.rmem_max"); v != "" {
		n, _ := strconv.Atoi(v)
		if n >= 16<<20 {
			out = append(out, Check{Group: g, Name: "Socket buffers", Level: OK, Detail: HumanBytes(uint64(n)) + " max"})
		} else {
			out = append(out, Check{Group: g, Name: "Socket buffers", Level: Warn, Detail: HumanBytes(uint64(n)) + " max — small for high-latency links", Fix: "run Optimize from the main menu"})
		}
	}
	if v := sysctlValue("net.ipv4.ip_forward"); v == "0" {
		out = append(out, Check{Group: g, Name: "IP forwarding", Level: Fail, Detail: "disabled — forwarded ports cannot pass", Fix: "run Optimize from the main menu"})
	} else if v == "1" {
		out = append(out, Check{Group: g, Name: "IP forwarding", Level: OK, Detail: "enabled"})
	}
	for _, mod := range []string{"wireguard", "ip_gre", "ipip", "sit", "vxlan"} {
		if _, err := os.Stat("/sys/module/" + mod); err != nil {
			if runWithTimeout(5*time.Second, "modprobe", "-n", "--", mod) != nil {
				out = append(out, Check{Group: g, Name: "Kernel module", Level: Warn, Detail: mod + " not available", Fix: "methods that need " + mod + " will not start on this kernel"})
			}
		}
	}
	out = append(out, Check{Group: g, Name: "System time", Level: Info, Detail: time.Now().Format("2006-01-02 15:04:05 MST")})
	return out
}

func runWithTimeout(timeout time.Duration, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return exec.CommandContext(ctx, name, args...).Run()
}

func unitActive(unit string) bool {
	return runWithTimeout(10*time.Second, "systemctl", "is-active", "--quiet", "--", unit) == nil
}

func unitEnabled(unit string) bool {
	return runWithTimeout(10*time.Second, "systemctl", "is-enabled", "--quiet", "--", unit) == nil
}

func listening(port int, network string) bool {
	return listeningAddr("", port, network)
}

func listeningAddr(host string, port int, network string) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	ip := net.ParseIP(strings.TrimSpace(host))
	hasConcreteHost := ip != nil && !ip.IsUnspecified()
	switch network {
	case "udp":
		if hasConcreteHost {
			c, err := net.ListenPacket("udp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
			if err == nil {
				_ = c.Close()
				return false
			}
			if errors.Is(err, syscall.EADDRINUSE) {
				return true
			}
		}
		c, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			return errors.Is(err, syscall.EADDRINUSE)
		}
		_ = c.Close()
		return false
	default:
		if hasConcreteHost {
			c, err := dial("tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)), time.Second)
			if err == nil {
				_ = c.Close()
				return true
			}
		}
		c, err := dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err != nil {
			return false
		}
		_ = c.Close()
		return true
	}
}

func serviceChecks(storeDir string) []Check {
	var out []Check
	const g = "Web Panel"
	st, err := catalog.LoadStore(storeDir)
	switch {
	case !unitEnabled("mintunn-panel.service"):
		out = append(out, Check{Group: g, Name: "Service", Level: Info, Detail: "off"})
	case unitActive("mintunn-panel.service"):
		out = append(out, Check{Group: g, Name: "Service", Level: OK, Detail: "running"})
		if err == nil {
			if listening(st.PanelPort, "tcp") {
				out = append(out, Check{Group: g, Name: "Port", Level: OK, Detail: fmt.Sprintf("%d listening", st.PanelPort)})
			} else {
				out = append(out, Check{Group: g, Name: "Port", Level: Warn, Detail: fmt.Sprintf("%d not answering", st.PanelPort), Fix: "Web Panel → restart it"})
			}
		}
	default:
		out = append(out, Check{Group: g, Name: "Service", Level: Fail, Detail: "enabled but not running", Fix: "journalctl -u mintunn-panel -n 30"})
	}

	const a = "Agent"
	switch {
	case unitActive("mintunn-agent.service"):
		out = append(out, Check{Group: a, Name: "Service", Level: OK, Detail: "running (failover, tunnel benchmark)"})
	default:
		out = append(out, Check{Group: a, Name: "Service", Level: Warn, Detail: "not running: no failover, and the other server cannot benchmark through the tunnels",
			Fix: "systemctl enable --now mintunn-agent"})
	}

	const p = "Built-in Proxy"
	if c := localproxy.Load(); c.Enabled {
		if localproxy.Running() && listening(c.Port, "tcp") {
			out = append(out, Check{Group: p, Name: "Service", Level: OK, Detail: fmt.Sprintf("%s on port %d (127.0.0.1 and the tunnel IPs)", c.Type, c.Port)})
		} else {
			out = append(out, Check{Group: p, Name: "Service", Level: Fail, Detail: "enabled but not answering", Fix: "Manage → Built-in Proxy → Enable / Change"})
		}
	}
	return out
}

func tunnelChecks(storeDir string) []Check {
	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		return []Check{{Group: "Tunnels", Name: "State file", Level: Fail, Detail: err.Error(), Fix: "restore it from Backup & Restore"}}
	}
	if len(st.Tunnels) == 0 {
		return []Check{{Group: "Tunnels", Name: "Configured tunnels", Level: Warn, Detail: "none", Fix: "Setup Iran or Setup Kharej from the main menu"}}
	}
	// Each tunnel pings its peer for about a second; check them side by side
	// and keep the report in tunnel order.
	per := make([][]Check, len(st.Tunnels))
	var wg sync.WaitGroup
	limit := make(chan struct{}, 12)
	for i, t := range st.Tunnels {
		limit <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			per[i] = tunnelChecksFor(storeDir, t)
		}()
	}
	wg.Wait()
	var out []Check
	for _, c := range per {
		out = append(out, c...)
	}
	return out
}

func tunnelChecksFor(storeDir string, t catalog.TunnelConfig) []Check {
	eff := tunnel.Effective(t)
	g := "Tunnel: " + t.Name + " (" + MethodLabel(t) + ", " + t.Role + ")"
	var out []Check
	s := tunnel.GetStatus(t)
	l4 := eff.InterfaceLess()
	switch {
	case l4 && s.Up():
		out = append(out, Check{Group: g, Name: "State", Level: OK, Detail: fmt.Sprintf("service active, local engine reports %d session(s)", tunnel.L4Links(t.Name))})
	case l4 && s.Service == "active":
		out = append(out, Check{Group: g, Name: "State", Level: Fail, Detail: "service active, local engine reports no sessions",
			Fix: "check that both servers use the same transport, port and token, and that the Iran port is open; Live Log shows the Kharej server's errors"})
	case s.Up():
		out = append(out, Check{Group: g, Name: "State", Level: OK, Detail: "running, interface up"})
	case s.Service == "active":
		out = append(out, Check{Group: g, Name: "State", Level: Fail, Detail: "service runs but " + tunnel.Dev(t.Name) + " is down", Fix: "Manage → Manage Tunnels → " + t.Name + " → Live Log"})
	default:
		out = append(out, Check{Group: g, Name: "State", Level: Fail, Detail: s.Service, Fix: "Manage → Manage Tunnels → " + t.Name + " → Start, then Live Log if it stops"})
	}

	if l4 && s.Up() {
		peer := Check{Group: g, Name: "Peer through tunnel", Level: Warn, Detail: "awaiting peer verification"}
		if tunnel.VerifiedPeer(t, s) {
			peer.Level, peer.Detail = OK, "peer verified by the tunnel engine"
		}
		out = append(out, peer)
	}

	if _, err := os.Stat(storeDir + "/tunnels/" + t.Name + ".env"); err != nil {
		out = append(out, Check{Group: g, Name: "Config", Level: Fail, Detail: "env file missing", Fix: "Manage → Manage Tunnels → " + t.Name + " → Restart"})
	}

	if len(t.Token) == 64 {
		out = append(out, Check{Group: g, Name: "Secret token", Level: OK, Detail: "set (" + t.Token[:6] + "…)"})
	} else {
		out = append(out, Check{Group: g, Name: "Secret token", Level: Fail, Detail: "missing", Fix: "Edit → Secret Token"})
	}

	if s.Up() && !l4 {
		if b, err := os.ReadFile("/sys/class/net/" + tunnel.Dev(t.Name) + "/mtu"); err == nil && eff.MTU > 0 {
			mtu := strings.TrimSpace(string(b))
			if mtu != strconv.Itoa(eff.MTU) {
				out = append(out, Check{Group: g, Name: "MTU", Level: Warn, Detail: mtu + " on the interface, " + strconv.Itoa(eff.MTU) + " configured", Fix: "Restart the tunnel"})
			} else {
				out = append(out, Check{Group: g, Name: "MTU", Level: OK, Detail: mtu})
			}
		}
		if eff.TunRemote4 != "" {
			out = append(out, pingCheck(g, tunnel.Dev(t.Name), eff.TunRemote4))
		}
	}

	// A passive side (reverse iran, direct L4/carrier/stream-stealth kharej, or direct kernel/engine) must hold its port.
	if m, ok := catalog.LookupMethod(eff.Method); ok && eff.Port > 0 && s.Service == "active" {
		network := "udp"
		if ((eff.Reverse || eff.Carrier) && !m.Crypt() && m.Name != "wireguard") || m.L4() || eff.Method == "faketcp" || m.StreamStealth() {
			network = "tcp"
		}
		if eff.Method == "udp" || eff.Method == "udpmux" || eff.Method == "game-kcp" || eff.Method == catalog.MethodQUICDatagram {
			network = "udp" // layer 4 over KCP or QUIC
		}
		ports := strconv.Itoa(eff.Port)
		passive := tunnel.IsPassivePeer(eff)
		shouldListen := passive || (!eff.Reverse && !eff.DirectL4 && !eff.Carrier && !m.StreamStealth())
		// pck and faketcp read their segments off the wire; no socket listens.
		if shouldListen && eff.Method != "pck" && eff.Method != "faketcp" {
			if listeningAddr(eff.LocalIP, eff.Port, network) {
				out = append(out, Check{Group: g, Name: "Tunnel port", Level: OK, Detail: fmt.Sprintf("%d/%s bound", eff.Port, network)})
			} else if passive {
				out = append(out, Check{Group: g, Name: "Tunnel port", Level: Fail, Detail: fmt.Sprintf("%d/%s not bound", eff.Port, network), Fix: "Live Log — another program may hold the port"})
			}
		}
		if eff.Role == "iran" && eff.Reverse {
			out = append(out, Check{Group: g, Name: "Firewall", Level: Info, Detail: fmt.Sprintf("kharej dials in: %s/%s must be open here", ports, network)})
		} else if eff.Role == "kharej" && (eff.DirectL4 || eff.Carrier || (m.StreamStealth() && !eff.Reverse)) {
			out = append(out, Check{Group: g, Name: "Firewall", Level: Info, Detail: fmt.Sprintf("iran dials in: %s/%s must be open here", ports, network)})
		}
	}

	if t.BackupMethod != "" {
		if tunnel.OnBackup(t.Name) {
			out = append(out, Check{Group: g, Name: "Failover", Level: Warn, Detail: "running on the backup " + t.BackupMethod + ": " + t.Method + " did not carry traffic",
				Fix: "the agent tries " + t.Method + " again every hour; journalctl -u mintunn-agent shows why it switched"})
		} else {
			out = append(out, Check{Group: g, Name: "Failover", Level: OK, Detail: "on " + t.Method + ", backup " + t.BackupMethod})
		}
	}

	if eff.Role == "iran" {
		if len(eff.Ports) == 0 {
			if l4 {
				out = append(out, Check{Group: g, Name: "Forwarded ports", Level: Warn, Detail: "none — layer-4 tunnels only carry listed ports", Fix: "Manage -> Edit -> Forwarded Ports"})
			} else {
				out = append(out, Check{Group: g, Name: "Forwarded ports", Level: Info, Detail: "none"})
			}
		} else {
			out = append(out, Check{Group: g, Name: "Forwarded ports", Level: OK, Detail: strings.Join(eff.Ports, ", ")})
			if l4 && s.Service == "active" {
				out = append(out, l4ForwardChecks(g, eff)...)
			} else if s.Service == "active" && eff.TunRemote4 != "" {
				out = append(out, forwardChecks(g, eff)...)
			}
		}
	}
	return out
}

// dial is net.DialTimeout; a variable so tests can stand in for the Kharej server.
var dial = net.DialTimeout

// forwardChecks dials the Kharej end of every forwarded port through the tunnel,
// which is where the Iran server's DNAT sends it, so a forward to a port nothing
// listens on (or one written the wrong way round) shows up here and not as a
// silent timeout in a client. TCP only: an idle UDP port gives no answer either way.
func forwardChecks(g string, t catalog.TunnelConfig) []Check {
	var out []Check
	for _, entry := range t.Ports {
		src, dst, found := strings.Cut(entry, "=")
		if !found {
			dst = src
		}
		name := "Forward " + src
		if found {
			name = "Forward " + entry
		}
		c, err := dial("tcp", net.JoinHostPort(t.TunRemote4, dst), 2*time.Second)
		switch {
		case err == nil:
			c.Close()
			out = append(out, Check{Group: g, Name: name, Level: OK, Detail: "Kharej port " + dst + " answers"})
		case isRefused(err):
			fix := "start the service on Kharej port " + dst + ", listening on 0.0.0.0 or the tunnel IP " + t.TunRemote4
			if found {
				fix += "; in " + entry + " the first port is Iran's and the second is Kharej's"
			}
			out = append(out, Check{Group: g, Name: name, Level: Warn, Detail: "nothing listens on Kharej port " + dst, Fix: fix})
		default:
			out = append(out, Check{Group: g, Name: name, Level: Warn, Detail: "Kharej port " + dst + " does not answer", Fix: "a firewall on the Kharej server may drop it, or its service is slow to accept"})
		}
	}
	return out
}

// l4ForwardChecks checks that the engine of a layer-4 tunnel holds every
// forwarded port; the Kharej end is only reachable through the tunnel itself.
func l4ForwardChecks(g string, t catalog.TunnelConfig) []Check {
	var out []Check
	for _, entry := range t.Ports {
		src, _, _ := strings.Cut(entry, "=")
		port, err := strconv.Atoi(strings.TrimSpace(src))
		if err != nil || port <= 0 || port > 65535 {
			out = append(out, Check{Group: g, Name: "Forward " + entry, Level: Fail, Detail: "invalid forward port " + src})
			continue
		}
		if listening(port, "tcp") {
			out = append(out, Check{Group: g, Name: "Forward " + entry, Level: OK, Detail: "port " + src + "/tcp bound"})
		} else {
			out = append(out, Check{Group: g, Name: "Forward " + entry, Level: Fail, Detail: "port " + src + "/tcp not bound", Fix: "Live Log — another program may hold the port"})
		}
	}
	return out
}

func isRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

var pingLoss = regexp.MustCompile(`([0-9]+(?:\.[0-9]+)?)% packet loss`)

func pingCheck(g, device, ip string) Check {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil || parsed.IsUnspecified() {
		return Check{Group: g, Name: "Peer through tunnel", Level: Warn, Detail: "invalid peer address " + ip}
	}
	out, _ := tunnel.Run("ping", "-4", "-n", "-I", device, "-c", "3", "-i", "0.3", "-W", "2", "-q", "--", parsed.String())
	match := pingLoss.FindStringSubmatch(out)
	if len(match) != 2 {
		return Check{Group: g, Name: "Peer through tunnel", Level: Warn, Detail: "could not measure replies from " + ip}
	}
	loss, _ := strconv.ParseFloat(match[1], 64)
	switch {
	case loss == 0:
		return Check{Group: g, Name: "Peer through tunnel", Level: OK, Detail: ip + " answers"}
	case loss >= 100:
		return Check{Group: g, Name: "Peer through tunnel", Level: Fail, Detail: ip + " does not answer", Fix: "check the other server: same method, port and secret token; Health Check there too"}
	default:
		return Check{Group: g, Name: "Peer through tunnel", Level: Warn, Detail: ip + " answers with " + match[1] + "% loss", Fix: "Connection Test: try a method that passes cleanly, or rudp-fec"}
	}
}
