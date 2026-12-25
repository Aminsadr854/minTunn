package dpi

import (
	"bytes"
	"testing"
)

const secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestRoundTripAllProfiles(t *testing.T) {
	payload := []byte("sealed-payload-bytes")
	for _, p := range AllProfiles {
		tx, _ := NewFramer(p, secret)
		rx, _ := NewFramer(p, secret)
		for i := 0; i < 300; i++ { // crosses the 8-bit counter wrap
			got, err := rx.Unwrap(tx.Wrap(payload))
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("%s: round trip %d failed: %v", p, i, err)
			}
		}
	}
}

func TestWrongSecretRejected(t *testing.T) {
	for _, p := range []Profile{ProfileQUICv1, ProfileSRTPDirect, ProfileWGStealth, ProfileDNSCrypt, ProfileNTPDirect, ProfileOpenVPNDCO, ProfileSTUNTURN, ProfileGTPU, ProfileESPUDP} {
		a, _ := NewFramer(p, secret)
		b, _ := NewFramer(p, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
		if _, err := b.Unwrap(a.Wrap([]byte("x"))); err == nil {
			t.Fatalf("%s: frame from another key accepted", p)
		}
	}
}

func TestDTLSLengthChecked(t *testing.T) {
	f, _ := NewFramer(ProfileDTLS13, secret)
	w := f.Wrap([]byte("abc"))
	if _, err := f.Unwrap(w[:len(w)-1]); err == nil {
		t.Fatal("truncated DTLS record accepted")
	}
}

func TestGameDTLSWireCompatibleWithDTLS13(t *testing.T) {
	oldF, err := NewFramer(ProfileDTLS13, secret)
	if err != nil {
		t.Fatal(err)
	}
	newF, err := NewFramer(ProfileGameDTLS, secret)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("competitive-game-frame-64b")
	// Legacy dtls-1.3 -> upgraded game-dtls
	got, err := newF.Unwrap(oldF.Wrap(payload))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("game-dtls failed to unwrap dtls-1.3 frame: %q %v", got, err)
	}
	// Upgraded game-dtls -> legacy dtls-1.3
	got, err = oldF.Unwrap(newF.Wrap(payload))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("dtls-1.3 failed to unwrap game-dtls frame: %q %v", got, err)
	}
}

func TestXORRecoverBothShards(t *testing.T) {
	a := []byte("first packet, longer one")
	b := []byte("second")
	parity := PutXORParity(make([]byte, 64), a, b)
	dst := make([]byte, 0, 64)
	gotB, err := RecoverXOR(dst, a, true, parity)
	if err != nil || !bytes.Equal(gotB, b) {
		t.Fatalf("recover b: %q %v", gotB, err)
	}
	gotA, err := RecoverXOR(dst, b, false, parity)
	if err != nil || !bytes.Equal(gotA, a) {
		t.Fatalf("recover a: %q %v", gotA, err)
	}
	pBuf := make([]byte, 1500)
	rBuf := make([]byte, 0, 1500)
	p1 := make([]byte, 1400)
	p2 := make([]byte, 1200)
	if allocs := testing.AllocsPerRun(100, func() {
		par := PutXORParity(pBuf, p1, p2)
		_, _ = RecoverXOR(rBuf, p1, true, par)
	}); allocs > 0 {
		t.Fatalf("XOR parity/recover allocated %.1f times", allocs)
	}
}

func TestFECRecoversAnySingleLoss(t *testing.T) {
	type wirePkt struct {
		group uint32
		shard byte
		data  []byte
	}
	for drop := 0; drop < 3; drop++ {
		var enc FECEncoder
		var dec FECDecoder
		var sent []wirePkt
		payloads := [][]byte{[]byte("packet-zero-xx"), []byte("p1")}
		for _, p := range payloads {
			g, s := enc.Next()
			sent = append(sent, wirePkt{g, s, append([]byte(nil), p...)})
			if par, pg := enc.Commit(p, make([]byte, 64)); par != nil {
				sent = append(sent, wirePkt{pg, ShardParity, append([]byte(nil), par...)})
			}
		}
		if len(sent) != 3 {
			t.Fatalf("expected 3 wire packets, got %d", len(sent))
		}
		var got [][]byte
		for i, w := range sent {
			if i == drop {
				continue
			}
			var rec []byte
			if w.shard == ShardParity {
				rec = dec.OnParity(w.group, w.data)
			} else {
				got = append(got, w.data)
				rec = dec.OnData(w.group, w.shard, w.data)
			}
			if rec != nil {
				got = append(got, append([]byte(nil), rec...))
			}
		}
		if drop < 2 && len(got) != 2 {
			t.Fatalf("drop=%d: got %d packets, want 2", drop, len(got))
		}
		for _, want := range payloads {
			found := false
			for _, g := range got {
				found = found || bytes.Equal(g, want)
			}
			if !found {
				t.Fatalf("drop=%d: payload %q not delivered", drop, want)
			}
		}
	}
}

// The new look-alikes must match what a decoder of the real protocol expects.
func TestProtocolLookAlikesAreWellFormed(t *testing.T) {
	payload := bytes.Repeat([]byte{0xab}, 300)

	turn, _ := NewFramer(ProfileSTUNTURN, secret)
	w := turn.Wrap(payload)
	if ch := int(w[0])<<8 | int(w[1]); ch < 0x4000 || ch > 0x4fff {
		t.Fatalf("TURN channel %#x outside 0x4000-0x4FFF", ch)
	}
	if n := int(w[2])<<8 | int(w[3]); n != len(payload) {
		t.Fatalf("TURN length %d, want %d", n, len(payload))
	}
	if _, err := turn.Unwrap(w[:len(w)-1]); err == nil {
		t.Fatal("truncated ChannelData accepted")
	}

	gtp, _ := NewFramer(ProfileGTPU, secret)
	w = gtp.Wrap(payload)
	if w[0]>>5 != 1 || w[0]&0x10 == 0 || w[1] != 0xff {
		t.Fatalf("GTP-U header %x: want version 1, PT=1, G-PDU", w[:2])
	}
	if n := int(w[2])<<8 | int(w[3]); n != len(payload) {
		t.Fatalf("GTP-U length %d, want %d", n, len(payload))
	}

	esp, _ := NewFramer(ProfileESPUDP, secret)
	a, b := esp.Wrap(payload), esp.Wrap(payload)
	spi := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	if spi < 256 {
		t.Fatalf("ESP SPI %d is reserved (0 marks IKE on port 4500)", spi)
	}
	seqA := uint32(a[4])<<24 | uint32(a[5])<<16 | uint32(a[6])<<8 | uint32(a[7])
	seqB := uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
	if seqA != 1 || seqB != 2 {
		t.Fatalf("ESP sequence %d, %d: want 1, 2", seqA, seqB)
	}
}

func TestFECSlotPoisoningPrevented(t *testing.T) {
	first := []byte("genuine-first-packet-bytes")
	second := []byte("genuine-second")
	realParity := PutXORParity(make([]byte, 128), first, second)

	// Case 1: genuine data buffered, attacker sends structurally valid parity with mismatched known length.
	var dec FECDecoder
	if got := dec.OnData(1, ShardData0, first); got != nil {
		t.Fatal("unexpected recovery on first shard")
	}
	spoofParity := PutXORParity(make([]byte, 128), []byte("wrong-len"), []byte("x"))
	if got := dec.OnParity(1, spoofParity); got != nil {
		t.Fatalf("spoofed parity recovered unexpected data: %q", got)
	}
	// Genuine parity must still recover because the failed RecoverXOR did not poison the slot.
	if got := dec.OnParity(1, realParity); !bytes.Equal(got, second) {
		t.Fatalf("genuine parity after spoofed parity recovered %q, want %q", got, second)
	}

	// Case 2: genuine parity buffered, attacker sends data shard with wrong length.
	if got := dec.OnParity(2, realParity); got != nil {
		t.Fatal("unexpected recovery on parity alone")
	}
	if got := dec.OnData(2, ShardData0, []byte("wrong-len")); got != nil {
		t.Fatalf("spoofed data recovered unexpected data: %q", got)
	}
	if got := dec.OnData(2, ShardData0, first); !bytes.Equal(got, second) {
		t.Fatalf("genuine data after spoofed data recovered %q, want %q", got, second)
	}

	// Case 3: malformed parity arrives first on an empty slot; must not occupy slot.
	badParity := append([]byte(nil), realParity[:len(realParity)-2]...)
	if got := dec.OnParity(3, badParity); got != nil {
		t.Fatal("malformed parity recovered data")
	}
	if got := dec.OnParity(3, realParity); got != nil {
		t.Fatal("parity alone recovered data")
	}
	if got := dec.OnData(3, ShardData0, first); !bytes.Equal(got, second) {
		t.Fatalf("recovery after malformed parity = %q, want %q", got, second)
	}
}

func TestFECDuplicateShardDoesNotOverwrite(t *testing.T) {
	first := []byte("authentic-shard-zero")
	second := []byte("authentic-shard-1")
	realParity := PutXORParity(make([]byte, 128), first, second)

	// Duplicate data shard with different bytes must not overwrite buffered ShardData0.
	var dec FECDecoder
	dec.OnData(1, ShardData0, first)
	spoofedDup := bytes.Repeat([]byte("Z"), len(first))
	if got := dec.OnData(1, ShardData0, spoofedDup); got != nil {
		t.Fatal("duplicate data unexpectedly recovered")
	}
	if got := dec.OnParity(1, realParity); !bytes.Equal(got, second) {
		t.Fatalf("after duplicate data overwrite attempt: got %q, want %q", got, second)
	}

	// Duplicate parity shard with different bytes must not overwrite buffered ShardParity.
	dec.OnParity(2, realParity)
	spoofedPar := PutXORParity(make([]byte, 128), spoofedDup, bytes.Repeat([]byte("Y"), len(second)))
	if got := dec.OnParity(2, spoofedPar); got != nil {
		t.Fatal("duplicate parity unexpectedly recovered")
	}
	if got := dec.OnData(2, ShardData0, first); !bytes.Equal(got, second) {
		t.Fatalf("after duplicate parity overwrite attempt: got %q, want %q", got, second)
	}
}

func TestRecoverXORRejectsTruncatedAndOversizedParity(t *testing.T) {
	a := []byte("first packet, much longer than second")
	b := []byte("short")
	parity := PutXORParity(make([]byte, 128), a, b)
	dst := make([]byte, 0, 128)

	// Truncated parity whose body is still >= len(b) (target) but < max(len(a), len(b)).
	truncated := parity[:4+len(b)]
	if _, err := RecoverXOR(dst, a, true, truncated); err != ErrInvalidFrame {
		t.Fatalf("truncated parity: got %v, want ErrInvalidFrame", err)
	}
	// Oversized parity with extra trailing byte.
	oversized := append(append([]byte(nil), parity...), 0x00)
	if _, err := RecoverXOR(dst, a, true, oversized); err != ErrInvalidFrame {
		t.Fatalf("oversized parity: got %v, want ErrInvalidFrame", err)
	}
}

func TestFECEncoderCommitShortDstNoPanic(t *testing.T) {
	var enc FECEncoder
	g0, s0 := enc.Next()
	if par, pg := enc.Commit([]byte("packet-zero-data"), make([]byte, 64)); par != nil || pg != 0 {
		t.Fatalf("first commit returned parity %v group %d", par, pg)
	}
	g1, s1 := enc.Next()
	if g1 != g0 || s0 != ShardData0 || s1 != ShardData1 {
		t.Fatalf("unexpected group/shards: (%d,%d) then (%d,%d)", g0, s0, g1, s1)
	}
	// dst capacity is far too small; Commit must reset cleanly without panicking.
	if par, pg := enc.Commit([]byte("packet-one-data"), make([]byte, 0, 4)); par != nil || pg != 0 {
		t.Fatalf("short dst commit returned parity=%v group=%d, want nil, 0", par, pg)
	}
	g2, s2 := enc.Next()
	if g2 != g0+1 || s2 != ShardData0 {
		t.Fatalf("after short dst: group=%d shard=%d, want %d, %d", g2, s2, g0+1, ShardData0)
	}
	// Next group with adequate dst succeeds normally.
	enc.Commit([]byte("next-a"), make([]byte, 64))
	par, pg := enc.Commit([]byte("next-b"), make([]byte, 64))
	if par == nil || pg != g2 {
		t.Fatalf("subsequent group failed: par=%v pg=%d", par, pg)
	}
}

func TestPutXORParityGuardsOverflowAndCapacity(t *testing.T) {
	big := make([]byte, 0x10000)
	if got := PutXORParity(make([]byte, 0x10004), big, []byte("x")); got != nil {
		t.Fatal("PutXORParity accepted slice > 0xffff")
	}
	if got := PutXORParity(make([]byte, 0x10004), []byte("x"), big); got != nil {
		t.Fatal("PutXORParity accepted second slice > 0xffff")
	}
	if got := PutXORParity(make([]byte, 0, 4), []byte("hello"), []byte("world")); got != nil {
		t.Fatal("PutXORParity accepted dst with insufficient capacity")
	}
}
