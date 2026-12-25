package main

import (
	"bytes"
	"net/netip"
	"testing"

	"mintunn/pkg/crypto"
	"mintunn/pkg/dpi"
)

func TestDupFilterSlidingWindow(t *testing.T) {
	var f dupFilter
	// Seq 0 is tracked normally via inited, not bypassed.
	if f.Seen(0) {
		t.Fatal("initial seq 0 marked seen")
	}
	if !f.Commit(0) {
		t.Fatal("initial seq 0 commit failed")
	}
	if !f.Seen(0) || f.Commit(0) {
		t.Fatal("duplicate seq 0 accepted")
	}
	// First packet and duplicate copy.
	if f.Seen(10) || !f.Commit(10) {
		t.Fatal("packet 10 rejected")
	}
	if !f.Seen(10) || f.Commit(10) {
		t.Fatal("duplicate copy accepted")
	}
	// Out-of-order arrival still accepted once, duplicate dropped.
	for _, seq := range []uint32{13, 11, 12} {
		if f.Seen(seq) || !f.Commit(seq) {
			t.Fatalf("out-of-order packet %d rejected", seq)
		}
	}
	for _, seq := range []uint32{11, 12, 13} {
		if !f.Seen(seq) || f.Commit(seq) {
			t.Fatalf("replayed out-of-order packet %d accepted", seq)
		}
	}
	// Advance past window -> old seq rejected.
	if f.Seen(100) || !f.Commit(100) {
		t.Fatal("forward jump rejected")
	}
	if !f.Seen(20) || f.Commit(20) {
		t.Fatal("stale packet outside 64-slot window accepted")
	}
	// Wraparound through 0xffffffff -> 0 deduplicates 0 properly.
	var w dupFilter
	if !w.Commit(0xfffffffe) || !w.Commit(0xffffffff) || !w.Commit(0) {
		t.Fatal("wraparound sequence rejected")
	}
	if !w.Seen(0) || w.Commit(0) {
		t.Fatal("duplicate seq 0 after wraparound accepted")
	}
	if w.Seen(1) || !w.Commit(1) {
		t.Fatal("seq 1 after wraparound rejected")
	}
}

func TestDupFilterPreAuthSpoofDoesNotPoison(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tx, err := crypto.NewFastAEAD(secret, "iran>kharej")
	if err != nil {
		t.Fatal(err)
	}
	rx, err := crypto.NewFastAEAD(secret, "iran>kharej")
	if err != nil {
		t.Fatal(err)
	}
	senderFramer, err := dpi.NewFramer(dpi.ProfileGameDUP, secret)
	if err != nil {
		t.Fatal(err)
	}
	recvFramer, err := dpi.NewFramer(dpi.ProfileGameDUP, secret)
	if err != nil {
		t.Fatal(err)
	}
	tun := &udpTunnel{rx: rx, framer: recvFramer, dup: true}
	src := netip.MustParseAddrPort("198.51.100.10:40000")
	plainBuf := make([]byte, 512)

	process := func(wire []byte) ([]byte, bool) {
		seq, ct, err := recvFramer.ParseGameDupHeader(wire)
		if err != nil || tun.dedup.Seen(seq) {
			return nil, false
		}
		plain, ok := tun.open(ct, src, plainBuf)
		if !ok {
			return nil, false
		}
		tun.dedup.Commit(seq)
		return bytes.Clone(plain), true
	}

	// Deliver legitimate packet 1.
	pkt1 := senderFramer.Wrap(tx.Seal(nil, []byte("tick-1"), 0))
	if got, ok := process(pkt1); !ok || string(got) != "tick-1" {
		t.Fatalf("legitimate packet 1 failed: ok=%v got=%q", ok, got)
	}
	// Duplicate copy of packet 1 is dropped by Seen before AEAD.
	if _, ok := process(pkt1); ok {
		t.Fatal("duplicate packet 1 accepted")
	}

	// Inject spoofed unauthenticated packet with a huge future sequence number.
	spoofed := bytes.Clone(senderFramer.Wrap(tx.Seal(nil, []byte("forged"), 0)))
	// Forge high seq (0x00ffffff) and corrupt ciphertext so AEAD fails.
	spoofed[0], spoofed[1], spoofed[2], spoofed[3] = 0x00, 0xff, 0xff, 0xff
	spoofed[len(spoofed)-1] ^= 0xff
	if _, ok := process(spoofed); ok {
		t.Fatal("spoofed packet accepted")
	}

	// Legitimate packet 2 (low seq) must STILL be accepted — dupFilter was not poisoned.
	pkt2 := senderFramer.Wrap(tx.Seal(nil, []byte("tick-2"), 0))
	if got, ok := process(pkt2); !ok || string(got) != "tick-2" {
		t.Fatalf("legitimate packet 2 dropped after spoof: ok=%v got=%q", ok, got)
	}
}

func TestGamingFramersRoundTrip(t *testing.T) {
	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	payload := []byte("game-tick-packet-64bytes")
	for _, p := range []dpi.Profile{dpi.ProfileGameUDP, dpi.ProfileGameFEC, dpi.ProfileGameDUP} {
		f, err := dpi.NewFramer(p, secret)
		if err != nil {
			t.Fatalf("NewFramer(%s): %v", p, err)
		}
		wire := f.Wrap(payload)
		got, err := f.Unwrap(wire)
		if err != nil || string(got) != string(payload) {
			t.Fatalf("%s unwrap mismatch: got=%q err=%v", p, got, err)
		}
		if p == dpi.ProfileGameDUP {
			seq, body, err := f.ParseGameDupHeader(wire)
			if err != nil || seq == 0 || string(body) != string(payload) {
				t.Fatalf("ParseGameDupHeader: seq=%d body=%q err=%v", seq, body, err)
			}
		}
	}
}
