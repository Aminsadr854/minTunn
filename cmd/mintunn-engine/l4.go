package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mintunn/pkg/atomicfile"
	"mintunn/pkg/l4"
	"mintunn/pkg/tunnel"
)

// validIdentifier checks that a tunnel name or device identifier contains only
// safe path-segment characters [A-Za-z0-9._-] and cannot traverse directories.
func validIdentifier(s string) bool {
	if s == "" || s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

// runL4 serves a layer-4 tunnel (pkg/l4) in either Reverse or Direct mode.
// With no interface to count on, it publishes its byte counters and local
// control/probe sockets under tunnel.L4Dir/<dev>.
func runL4(cfg config) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return runL4Context(ctx, cfg)
}

func runL4Context(ctx context.Context, cfg config) error {
	if !validIdentifier(cfg.dev) {
		return fmt.Errorf("invalid DEV %q", cfg.dev)
	}
	if !validIdentifier(cfg.name) {
		return fmt.Errorf("invalid NAME %q", cfg.name)
	}
	dir := filepath.Join(tunnel.L4Dir, cfg.dev)
	carrier, err := l4Config(cfg, dir)
	if err != nil {
		return err
	}
	carrier.OnReady = func() { markReady(cfg) }
	st := &l4.Stats{}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() { defer close(finished); publishL4(cfg, st, done) }()
	err = l4.Run(ctx, carrier, st)
	close(done)
	<-finished
	writeL4Counters(cfg, st, l4Key)
	return err
}

func l4Config(cfg config, dir string) (l4.Config, error) {
	if !validIdentifier(cfg.dev) {
		return l4.Config{}, fmt.Errorf("invalid DEV %q", cfg.dev)
	}
	if !validIdentifier(cfg.name) {
		return l4.Config{}, fmt.Errorf("invalid NAME %q", cfg.name)
	}
	forwards, err := l4.ParseForwards(strings.Fields(cfg.forwards))
	if err != nil {
		return l4.Config{}, err
	}
	pinDir := cfg.configDir
	if pinDir == "" {
		pinDir = "/etc/mintunn/tunnels"
	}
	pinPath := filepath.Join(pinDir, cfg.name+".peerpin")
	return l4.Config{
		Role:               cfg.role,
		Transport:          cfg.kind,
		Direct:             !cfg.reverse,
		Port:               cfg.port,
		LocalIP:            cfg.localIP,
		RemoteIP:           cfg.remoteIP,
		Path:               cfg.path,
		Token:              cfg.secret,
		Forwards:           forwards,
		SNI:                cfg.sni,
		LocalSocket:        filepath.Join(dir, "tg.sock"),
		ProbeSocket:        filepath.Join(dir, "probe.sock"),
		PeerPinPath:        pinPath,
		RateMbps:           cfg.rateMbps,
		Padding:            int(cfg.padding),
		Profile:            cfg.profile,
		Logf:               log.Printf,
		SendRealClientIP:   cfg.sendRealClientIP,
		StreamTLS:          cfg.streamTLS,
		StreamPin:          cfg.streamPin,
		StreamIdentityPath: cfg.streamIdentityPath,
		StreamPadding:      cfg.streamPadding,
		StreamJitter:       cfg.streamJitter,
		StreamEdge:         cfg.streamEdge,
		QUICObfuscate:      cfg.quicObfuscate,
		QUICCongestion:     cfg.quicCongestion,
		FECMode:            cfg.fecMode,
	}, nil
}

var l4Key = func() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "l4-" + hex.EncodeToString(b)
}()

func publishL4(cfg config, st *l4.Stats, done <-chan struct{}) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		writeL4Counters(cfg, st, l4Key)
		select {
		case <-done:
			return
		case <-t.C:
		}
	}
}

func writeL4Counters(cfg config, st *l4.Stats, key string) {
	if !validIdentifier(cfg.dev) {
		return
	}
	dir := filepath.Join(tunnel.L4Dir, cfg.dev)
	if err := os.MkdirAll(filepath.Join(dir, "statistics"), 0o700); err != nil {
		return
	}
	rx, tx := st.Up.Load(), st.Down.Load()
	if cfg.role == "kharej" {
		rx, tx = tx, rx
	}
	files := map[string]string{
		"ifindex":             key,
		"links":               strconv.FormatInt(st.Links.Load(), 10),
		"statistics/rx_bytes": strconv.FormatInt(rx, 10),
		"statistics/tx_bytes": strconv.FormatInt(tx, 10),
	}
	if peer := st.GetPeerIP(); peer != "" {
		files["peer_ip"] = peer
	}
	for name, v := range files {
		writeFileAtomic(filepath.Join(dir, name), v+"\n")
	}
}

func writeFileAtomic(path, text string) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return
	}
	if atomicfile.Replace(tmp, path) != nil {
		_ = os.Remove(tmp)
	}
}
