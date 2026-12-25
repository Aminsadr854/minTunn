package main

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"mintunn/pkg/crypto"
	"mintunn/pkg/dpi"
)

func TestAdaptiveFECUDPAuthenticatedRecovery(t *testing.T) {
	tx, err := crypto.NewFastAEAD("test secret", "iran>kharej|adaptive-fec-v1")
	if err != nil {
		t.Fatal(err)
	}
	rx, err := crypto.NewFastAEAD("test secret", "iran>kharej|adaptive-fec-v1")
	if err != nil {
		t.Fatal(err)
	}

	sender := udpTunnel{tx: tx}
	receiver := udpTunnel{rx: rx, adaptiveFEC: &udpAdaptiveFEC{epoch: 7}}
	peer := netip.MustParseAddrPort("127.0.0.1:12345")
	plainBuf := make([]byte, 512)
	var received [][]byte
	open := func(wire []byte) {
		receiver.receiveAdaptiveFEC(wire, peer, plainBuf, func(p []byte) {
			received = append(received, bytes.Clone(p))
		})
	}
	seal := func(epoch uint64, group uint32, shard byte, data []byte) []byte {
		plain := make([]byte, adaptiveFECEpochSize, adaptiveFECEpochSize+len(data))
		putAdaptiveFECEpoch(plain, epoch)
		return sender.sealAdaptiveFEC(make([]byte, 512), append(plain, data...), group, shard)
	}

	first, second := []byte("first packet"), []byte("second")
	parity := dpi.PutXORParity(make([]byte, 32), first, second)
	original := seal(100, 1, dpi.ShardData0, first)
	forged := bytes.Clone(original)
	forged[4] = dpi.ShardData1
	open(forged)
	if len(received) != 0 || receiver.adaptiveFEC.peerEpoch != 0 {
		t.Fatalf("mutated shard affected receiver state")
	}
	open(seal(100, 1, dpi.ShardParity, parity))
	open(original)
	open(seal(100, 1, dpi.ShardData1, second))
	if len(received) != 2 || !bytes.Equal(received[0], first) || !bytes.Equal(received[1], second) {
		t.Fatalf("received %q, want original and one recovery", received)
	}

	newOriginal := []byte("new epoch")
	open(seal(101, 1, dpi.ShardData0, newOriginal))
	open(seal(100, 2, dpi.ShardData0, first))
	if len(received) != 3 || !bytes.Equal(received[2], newOriginal) || receiver.adaptiveFEC.peerEpoch != 101 {
		t.Fatalf("old epoch affected delivery: epoch=%d packets=%q", receiver.adaptiveFEC.peerEpoch, received)
	}

	enc := &receiver.adaptiveFEC.enc
	now := time.Now()
	parityBuf := make([]byte, 32)
	for range 128 {
		enc.Next(now)
		enc.Commit(first, parityBuf)
	}
	report := dpi.AdaptiveFECReport{ThroughGroup: 64, Expected: 128, Lost: 9}
	var targetEpoch [adaptiveFECEpochSize]byte
	putAdaptiveFECEpoch(targetEpoch[:], 8)
	open(seal(101, 0, dpi.ShardData0, report.AppendTo(targetEpoch[:])))
	for range 2 {
		enc.Next(now)
		if parity, _ := enc.Commit(first, parityBuf); parity != nil {
			t.Fatal("feedback for a different epoch enabled parity")
		}
	}
	putAdaptiveFECEpoch(targetEpoch[:], 7)
	open(seal(101, 0, dpi.ShardData0, report.AppendTo(targetEpoch[:])))
	enc.Next(time.Now())
	enc.Commit(first, parityBuf)
	enc.Next(time.Now())
	if parity, _ := enc.Commit(first, parityBuf); parity == nil {
		t.Fatal("authenticated feedback did not enable parity")
	}
	if len(received) != 3 {
		t.Fatalf("feedback was delivered to tunnel device: %q", received)
	}

	// Simulate peer restart with a rolled-back clock after >10s idle: must reset epoch.
	receiver.adaptiveFEC.lastPeerActive = time.Now().Add(-adaptiveFECEpochIdleReset - time.Second)
	rolledBack := []byte("after-clock-rollback")
	open(seal(50, 1, dpi.ShardData0, rolledBack))
	if receiver.adaptiveFEC.peerEpoch != 50 || len(received) != 4 || !bytes.Equal(received[3], rolledBack) {
		t.Fatalf("idle epoch reset failed: epoch=%d packets=%q", receiver.adaptiveFEC.peerEpoch, received)
	}
}

func TestFixedFECPreAuthPoisoningAndSpoofedParity(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tx, err := crypto.NewFastAEAD(secret, "kharej>iran")
	if err != nil {
		t.Fatal(err)
	}
	rx, err := crypto.NewFastAEAD(secret, "kharej>iran")
	if err != nil {
		t.Fatal(err)
	}
	tun := &udpTunnel{rx: rx, fec: true}
	realPeer := netip.MustParseAddrPort("203.0.113.5:30001")
	spoofPeer := netip.MustParseAddrPort("198.51.100.99:40001")

	var enc dpi.FECEncoder
	var dec dpi.FECDecoder
	plainBuf := make([]byte, 512)
	var delivered [][]byte

	handle := func(wire []byte, src netip.AddrPort) {
		group, shard, payload, err := dpi.ParseRUDPHeader(wire)
		if err != nil {
			return
		}
		if shard == dpi.ShardParity {
			cur, hasCur := tun.loadPeerAP()
			if !hasCur || src.Addr().Unmap() != cur.Addr() {
				return
			}
			if rec := dec.OnParity(group, payload); rec != nil {
				if plain, err := tun.rx.Open(plainBuf, rec); err == nil && len(plain) > 0 {
					delivered = append(delivered, bytes.Clone(plain))
				}
			}
			return
		}
		if plain, ok := tun.open(payload, src, plainBuf); ok {
			if len(plain) > 0 {
				delivered = append(delivered, bytes.Clone(plain))
			}
			if rec := dec.OnData(group, shard, payload); rec != nil {
				if rplain, err := tun.rx.Open(plainBuf, rec); err == nil && len(rplain) > 0 {
					delivered = append(delivered, bytes.Clone(rplain))
				}
			}
		}
	}

	makeWire := func(group uint32, shard byte, payload []byte) []byte {
		w := make([]byte, 8+len(payload))
		dpi.PutRUDPHeader(w[:8], group, shard, len(payload))
		copy(w[8:], payload)
		return w
	}

	// Build one real 2+1 FEC group (pkt0 lost, pkt1 + parity arrive).
	ct0 := tx.Seal(nil, []byte("pkt-zero"), 0)
	g0, s0 := enc.Next()
	enc.Commit(ct0, make([]byte, 512))
	ct1 := tx.Seal(nil, []byte("pkt-one"), 0)
	g1, s1 := enc.Next()
	par, pg := enc.Commit(ct1, make([]byte, 512))
	if g0 != g1 || pg != g0 || par == nil {
		t.Fatal("failed to encode FEC group")
	}

	// Attacker injects forged data shard 0 for group g0 before real pkt1 arrives.
	forgedCT := bytes.Clone(ct0)
	forgedCT[len(forgedCT)-1] ^= 0xff
	handle(makeWire(g0, s0, forgedCT), spoofPeer)
	if _, hasPeer := tun.loadPeerAP(); hasPeer {
		t.Fatal("forged data shard set peer")
	}

	// Attacker replays parity from spoofPeer before peer is learned -> must be ignored.
	handle(makeWire(pg, dpi.ShardParity, par), spoofPeer)
	if _, hasPeer := tun.loadPeerAP(); hasPeer {
		t.Fatal("spoofed parity set peer")
	}

	// Real pkt1 arrives from realPeer -> authenticates, sets peer, stores shard 1 in clean slot.
	handle(makeWire(g1, s1, ct1), realPeer)
	// Attacker sends parity from spoofPeer -> dropped and does NOT hijack peer!
	handle(makeWire(pg, dpi.ShardParity, par), spoofPeer)
	if cur, _ := tun.loadPeerAP(); cur != realPeer {
		t.Fatalf("spoofed parity hijacked peer to %s", cur)
	}
	// Real parity from realPeer recovers lost pkt0 cleanly!
	handle(makeWire(pg, dpi.ShardParity, par), realPeer)
	if len(delivered) != 2 || string(delivered[0]) != "pkt-one" || string(delivered[1]) != "pkt-zero" {
		t.Fatalf("unexpected deliveries: %q", delivered)
	}
}
