package conntest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"syscall"
	"time"
)

// PathMTU finds the largest IPv4 packet that reaches the responder and comes back
// without fragmentation, by sending UDP probes with the Don't Fragment bit set.
// It returns 0 if nothing came back.
func PathMTU(ctx context.Context, l Link) int {
	token, err := hex.DecodeString(l.TokenHex)
	if err != nil || len(token) != tokenLen {
		return 0
	}
	dstIP := net.ParseIP(l.Host).To4()
	if dstIP == nil || l.UDPPort < 1 || l.UDPPort > 65535 {
		return 0
	}
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return 0
	}
	defer c.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stopClose()
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MTU_DISCOVER, syscall.IP_PMTUDISC_PROBE)
		})
	}
	dst := &net.UDPAddr{IP: dstIP, Port: l.UDPPort}
	buf := make([]byte, 2048)
	try := func(mtu int) bool {
		if ctx.Err() != nil || mtu-28 < trailerLen {
			return false
		}
		pkt := make([]byte, mtu-28) // IPv4 + UDP headers
		t := pkt[len(pkt)-trailerLen:]
		t[0] = kindPMTU
		t[1] = 0
		copy(t[12:], token)
		for attempt := 0; attempt < 3; attempt++ {
			if ctx.Err() != nil {
				return false
			}
			_, _ = rand.Read(t[2:12])
			if _, err := c.WriteToUDP(pkt, dst); err != nil {
				return false
			}
			dl := time.Now().Add(450 * time.Millisecond)
			if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
				dl = cdl
			}
			_ = c.SetReadDeadline(dl)
			for {
				n, from, err := c.ReadFromUDP(buf)
				if err != nil {
					break
				}
				if from == nil || !from.IP.Equal(dst.IP) || from.Port != dst.Port {
					continue
				}
				if n != len(pkt) || n < trailerLen {
					continue
				}
				rt := buf[n-trailerLen : n]
				if rt[0] != kindPMTU {
					continue
				}
				if subtle.ConstantTimeCompare(rt[12:], token) != 1 {
					continue
				}
				if !bytes.Equal(rt[2:12], t[2:12]) {
					continue
				}
				return true
			}
			if ctx.Err() != nil {
				return false
			}
		}
		return false
	}
	return searchPMTU(ctx, try, nil)
}
