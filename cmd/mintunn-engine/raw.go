package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"mintunn/pkg/eoip"
)

const minEthernetFrameLen = 14

// runRawBridge bridges a TAP device over raw IP: EoIP uses GRE (proto 47) exactly like
// RouterOS, EtherIP uses proto 97. Each engine filters by remote IP (and tunnel ID for
// EoIP), so several bridges can run on one server.
func runRawBridge(cfg config) error {
	sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	proto, hlen := "ip4:47", eoip.HeaderLen
	if cfg.kind == "etherip" {
		proto, hlen = "ip4:97", eoip.EtherIPHeaderLen
	}
	remote := net.ParseIP(cfg.remoteIP)
	if remote == nil || remote.To4() == nil {
		return fmt.Errorf("REMOTE_IP %q must be IPv4", cfg.remoteIP)
	}
	pc, err := net.ListenPacket(proto, cfg.path.LocalHost())
	if err != nil {
		return fmt.Errorf("open raw %s socket: %w", proto, err)
	}
	var closeConnOnce sync.Once
	closeConn := func() { closeConnOnce.Do(func() { _ = pc.Close() }) }
	defer closeConn()
	conn := pc.(*net.IPConn)
	forceBuffers(conn, socketBufferFor(cfg.profile))

	workers := workerCount(cfg.kind, cfg.profile)
	devs, rawCloseDevs, err := openDevices(cfg, workers, false)
	if err != nil {
		return err
	}
	var closeDevsOnce sync.Once
	closeDevs := func() { closeDevsOnce.Do(rawCloseDevs) }
	defer closeDevs()

	stopClose := context.AfterFunc(ctx, func() {
		closeConn()
		closeDevs()
	})
	defer stopClose()

	markReady(cfg)
	dst := &net.IPAddr{IP: remote}

	errc := make(chan error, workers*2)
	for i := 0; i < workers; i++ {
		d := devs[i%len(devs)]
		go func(dev *os.File) {
			out := make([]byte, hlen+maxPacket)
			for {
				n, err := dev.Read(out[hlen:])
				if err != nil {
					errc <- fmt.Errorf("read %s: %w", cfg.dev, err)
					return
				}
				if n < minEthernetFrameLen || hlen+n > maxUDPPayload {
					continue
				}
				if cfg.kind == "eoip" {
					eoip.PutHeader(out, cfg.tunnelID, n)
				} else {
					eoip.PutEtherIPHeader(out)
				}
				_, _ = conn.WriteToIP(out[:hlen+n], dst)
			}
		}(d)
		go func(dev *os.File) {
			buf := make([]byte, maxPacket)
			var errStreak int
			for {
				// Go strips the IPv4 header on ip4:<proto> sockets.
				n, src, err := conn.ReadFromIP(buf)
				if err != nil {
					if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
						errc <- err
						return
					}
					errStreak++
					backoff := min(time.Duration(errStreak)*10*time.Millisecond, 200*time.Millisecond)
					select {
					case <-ctx.Done():
						errc <- ctx.Err()
						return
					case <-time.After(backoff):
					}
					continue
				}
				errStreak = 0
				if !src.IP.Equal(remote) {
					continue
				}
				var frame []byte
				if cfg.kind == "eoip" {
					var id uint16
					id, frame, err = eoip.Decode(buf[:n])
					if err != nil || id != cfg.tunnelID {
						continue
					}
				} else if frame, err = eoip.DecodeEtherIP(buf[:n]); err != nil {
					continue
				}
				if len(frame) < minEthernetFrameLen {
					continue
				}
				_, _ = dev.Write(frame)
			}
		}(d)
	}
	err = <-errc
	cancel()
	if sigCtx.Err() != nil {
		return nil
	}
	return err
}
