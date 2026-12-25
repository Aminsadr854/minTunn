// mintunn-local runs the web panel on a desktop for trying the UI. Tunnels are
// simulated: systemctl and journalctl are answered in memory, nothing on the
// computer's network changes.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/localproxy"
	"mintunn/pkg/speedtest"
	"mintunn/pkg/tunnel"
	"mintunn/pkg/webpanel"
)

const (
	defaultAddr = "127.0.0.1:6969"
	basePath    = "/mintunn-local"
)

var (
	mu     sync.Mutex
	units  = map[string]string{}
	starts = map[string]time.Time{}
)

func parseSystemctlArgs(args []string) (props []string, quiet, valueOnly bool, unitArgs []string) {
	afterDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if afterDash {
			unitArgs = append(unitArgs, a)
			continue
		}
		switch {
		case a == "--":
			afterDash = true
		case a == "--quiet" || a == "-q":
			quiet = true
		case a == "--value":
			valueOnly = true
		case a == "-p" || a == "--property":
			if i+1 < len(args) {
				props = append(props, strings.Split(args[i+1], ",")...)
				i++
			}
		case strings.HasPrefix(a, "--property="):
			props = append(props, strings.Split(strings.TrimPrefix(a, "--property="), ",")...)
		case strings.HasPrefix(a, "-p") && len(a) > 2:
			props = append(props, strings.Split(a[2:], ",")...)
		case strings.HasPrefix(a, "-"):
			// ignore other flags such as --now
		default:
			unitArgs = append(unitArgs, a)
		}
	}
	return props, quiet, valueOnly, unitArgs
}

func parseJournalUnit(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(a, "--unit="):
			return strings.TrimPrefix(a, "--unit=")
		case a == "--unit" || a == "-u":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(a, "-u") && len(a) > 2:
			return a[2:]
		}
	}
	return ""
}

func fakeRun(name string, args ...string) (string, error) {
	mu.Lock()
	defer mu.Unlock()
	switch {
	case name == "systemctl" && len(args) > 0:
		props, quiet, valueOnly, unitArgs := parseSystemctlArgs(args[1:])
		switch args[0] {
		case "is-active":
			if len(unitArgs) == 0 {
				return "inactive", fmt.Errorf("inactive")
			}
			states := make([]string, 0, len(unitArgs))
			allActive := true
			for _, u := range unitArgs {
				s := units[u]
				if s == "" {
					s = "inactive"
				}
				if s != "active" {
					allActive = false
				}
				states = append(states, s)
			}
			out := ""
			if !quiet {
				out = strings.Join(states, "\n")
			}
			if !allActive {
				return out, fmt.Errorf("inactive")
			}
			return out, nil
		case "restart", "start":
			now := time.Now()
			for _, u := range unitArgs {
				units[u], starts[u] = "active", now
			}
		case "enable":
			// No-op in simulation; starting happens via restart/start.
		case "disable", "stop":
			for _, u := range unitArgs {
				units[u] = "inactive"
			}
		case "show":
			if len(unitArgs) == 0 {
				return "", nil
			}
			u := unitArgs[len(unitArgs)-1]
			if units[u] != "active" {
				return "", nil
			}
			if len(props) == 0 {
				return starts[u].Format("Mon 2006-01-02 15:04:05 MST"), nil
			}
			lines := make([]string, 0, len(props))
			for _, prop := range props {
				var val string
				switch prop {
				case "ActiveEnterTimestamp":
					val = starts[u].Format("Mon 2006-01-02 15:04:05 MST")
				case "ActiveEnterTimestampMonotonic":
					val = strconv.FormatInt(starts[u].UnixMicro(), 10)
				case "ActiveState":
					val = "active"
				case "SubState":
					val = "running"
				}
				if valueOnly {
					lines = append(lines, val)
				} else {
					lines = append(lines, prop+"="+val)
				}
			}
			return strings.Join(lines, "\n"), nil
		}
		return "", nil
	case name == "journalctl":
		u := parseJournalUnit(args)
		if u == "" {
			return "-- No entries --", nil
		}
		t := starts[u]
		if t.IsZero() {
			return "-- No entries --", nil
		}
		var b strings.Builder
		host, _ := os.Hostname()
		lines := []string{
			"Starting minTunn tunnel " + u + "...",
			"mintunn-kernel: tunnel up",
			"peer address active: 203.0.113.5:24001",
			"warning: peer keepalive timed out, retrying",
			"peer address active: 203.0.113.5:24001",
			"error: write device: input/output error (simulated)",
			"peer address active: 203.0.113.5:24001",
		}
		for i, l := range lines {
			fmt.Fprintf(&b, "%s %s %s: %s\n", t.Add(time.Duration(i)*time.Second).Format("2006-01-02T15:04:05-0700"), host, strings.TrimSuffix(u, ".service"), l)
		}
		return b.String(), nil
	}
	return "", fmt.Errorf("%s is not available in the local test", name)
}

func resolveDataDir(dirFlag string) (string, error) {
	if strings.TrimSpace(dirFlag) != "" {
		return dirFlag, nil
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "mintunn-local"), nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("resolve executable path: %w", err)
	}
	return filepath.Join(filepath.Dir(exe), "mintunn-local-data"), nil
}

func generateLoginCode() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func main() {
	dirFlag := flag.String("dir", "", "data directory (default: user config dir/mintunn-local)")
	codeFlag := flag.String("code", "", "panel login code (default: MINTUNN_LOCAL_CODE env, existing saved code, or generated random code)")
	addrFlag := flag.String("addr", defaultAddr, "listen address")
	flag.Parse()

	dir, err := resolveDataDir(*dirFlag)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatal(err)
	}
	tunnel.Run = fakeRun
	tunnel.TrafficDir = filepath.Join(dir, "traffic")
	simulateExtras()

	panelJSON := filepath.Join(dir, "panel.json")
	if _, err := os.Stat(panelJSON); os.IsNotExist(err) {
		b, err := json.Marshal(map[string]string{"base_path": basePath})
		if err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(panelJSON, b, 0o600); err != nil {
			log.Fatalf("write %s: %v", panelJSON, err)
		}
	} else if err != nil {
		log.Fatalf("stat %s: %v", panelJSON, err)
	}

	overrideCode := strings.TrimSpace(*codeFlag)
	if overrideCode == "" {
		overrideCode = strings.TrimSpace(os.Getenv("MINTUNN_LOCAL_CODE"))
	}

	var st *catalog.Store
	if err := catalog.WithStoreLock(dir, func() error {
		var err error
		st, err = catalog.LoadStore(dir)
		if err != nil {
			return err
		}
		changed := false
		if overrideCode != "" {
			if st.PanelCode != overrideCode {
				st.PanelCode = overrideCode
				changed = true
			}
		} else if strings.TrimSpace(st.PanelCode) == "" {
			generated, err := generateLoginCode()
			if err != nil {
				return fmt.Errorf("generate login code: %w", err)
			}
			st.PanelCode = generated
			changed = true
		}
		if changed {
			return st.Save()
		}
		return nil
	}); err != nil {
		log.Fatal(err)
	}

	if len(st.Tunnels) == 0 {
		for _, tc := range []catalog.TunnelConfig{
			{Role: "iran", Method: "gre", RemoteIP: "203.0.113.5", LocalIP: "198.51.100.1", Ports: []string{"443", "2053=8443"}},
			{Role: "iran", Method: "game-dtls", Reverse: true, LocalIP: "198.51.100.1"},
		} {
			if err := tunnel.Create(st, &tc); err != nil {
				log.Fatal(err)
			}
		}
	}
	for _, tc := range st.Tunnels {
		if err := tunnel.Apply(tc); err != nil {
			log.Fatalf("apply simulated tunnel %s: %v", tc.Name, err)
		}
	}

	srv := webpanel.NewServer(dir, *addrFlag)
	pc, err := webpanel.LoadConfig(dir)
	if err != nil {
		log.Fatal(err)
	}
	url := "http://" + *addrFlag + pc.BasePath + "/"
	fmt.Println("minTunn local panel (simulated tunnels)")
	fmt.Println("  Data dir:   " + dir)
	fmt.Println("  Address:    " + url)
	fmt.Println("  Login code: " + st.PanelCode)
	fmt.Println("Press Ctrl+C to stop.")
	if runtime.GOOS == "windows" {
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

// simulateExtras keeps Auto restart and the built-in proxy in memory, so the
// cards work without cron or systemd.
func simulateExtras() {
	var mu sync.Mutex
	hours := 6
	proxy := localproxy.Config{Type: localproxy.SOCKS5}
	webpanel.AutoRefreshHours = func() int { mu.Lock(); defer mu.Unlock(); return hours }
	webpanel.SetAutoRefresh = func(h int) error { mu.Lock(); hours = h; mu.Unlock(); return nil }
	webpanel.ProxyLoad = func() localproxy.Config { mu.Lock(); defer mu.Unlock(); return proxy }
	webpanel.ProxyEnable = func(c localproxy.Config) error {
		mu.Lock()
		c.Enabled = true
		proxy = c
		mu.Unlock()
		return nil
	}
	webpanel.ProxyDisable = func() error { mu.Lock(); proxy.Enabled = false; mu.Unlock(); return nil }
	webpanel.ProxyRunning = func() bool { mu.Lock(); defer mu.Unlock(); return proxy.Enabled }
	// Every simulated tunnel runs, and measures like a modest real link.
	webpanel.BenchStatuses = func(tcs []catalog.TunnelConfig) []tunnel.Status {
		out := tunnel.GetStatuses(tcs)
		for i := range out {
			out[i].LinkUp, out[i].Service = true, "active"
		}
		return out
	}
	webpanel.RunBench = func(ctx context.Context, target string) speedtest.Result {
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
		}
		n := float64(len(target) % 7)
		return speedtest.Result{AvgMs: 62 + n*9, JitterMs: 1.5 + n/3, DownloadMbps: 180 + n*41, UploadMbps: 70 + n*13}
	}
}
