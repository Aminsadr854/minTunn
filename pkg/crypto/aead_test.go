package crypto

import (
	"bytes"
	"runtime"
	"testing"
)

const testSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestSealOpenReplayAndTamper(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "iran>kharej")
	rx, _ := NewFastAEAD(testSecret, "iran>kharej")

	msg := []byte("hello tunnel")
	pkt := tx.Seal(nil, msg, 32)
	if bytes.Contains(pkt, msg) {
		t.Fatal("ciphertext leaked plaintext")
	}
	got, err := rx.Open(nil, pkt)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := rx.Open(nil, pkt); err != ErrReplayPacket {
		t.Fatalf("duplicate: want ErrReplayPacket, got %v", err)
	}
	pkt2 := tx.Seal(nil, msg, 16)
	pkt2[len(pkt2)-1] ^= 0xff
	if _, err := rx.Open(nil, pkt2); err != ErrAuthFailed {
		t.Fatalf("tampered: want ErrAuthFailed, got %v", err)
	}
}

func TestDirectionsUseDifferentKeys(t *testing.T) {
	a, _ := NewFastAEAD(testSecret, "iran>kharej")
	b, _ := NewFastAEAD(testSecret, "kharej>iran")
	if _, err := b.Open(nil, a.Seal(nil, []byte("x"), 0)); err != ErrAuthFailed {
		t.Fatalf("cross-direction packet must not authenticate, got %v", err)
	}
}

func TestRestartedSenderIsAccepted(t *testing.T) {
	rx, _ := NewFastAEAD(testSecret, "d")
	first, _ := NewFastAEAD(testSecret, "d")
	for i := 0; i < 100; i++ {
		if _, err := rx.Open(nil, first.Seal(nil, []byte("a"), 0)); err != nil {
			t.Fatal(err)
		}
	}
	restarted, _ := NewFastAEAD(testSecret, "d")
	if _, err := rx.Open(nil, restarted.Seal(nil, []byte("b"), 0)); err != nil {
		t.Fatalf("packet from restarted sender rejected: %v", err)
	}
}

func TestReorderedPacketsAccepted(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "d")
	rx, _ := NewFastAEAD(testSecret, "d")
	var pkts [][]byte
	for i := 0; i < 500; i++ {
		pkts = append(pkts, tx.Seal(nil, []byte{byte(i)}, 0))
	}
	for i := len(pkts) - 1; i >= 0; i-- {
		if _, err := rx.Open(nil, pkts[i]); err != nil {
			t.Fatalf("reordered packet %d rejected: %v", i, err)
		}
	}
}

func TestKeepaliveIsEmpty(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "d")
	rx, _ := NewFastAEAD(testSecret, "d")
	got, err := rx.Open(nil, tx.Seal(nil, nil, 8))
	if err != nil || len(got) != 0 {
		t.Fatalf("keepalive: %q %v", got, err)
	}
}

func TestSealDoesNotAllocate(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "d")
	rx, _ := NewFastAEAD(testSecret, "d")
	payload := make([]byte, 1400)
	dst := make([]byte, 0, 1600)
	allocs := testing.AllocsPerRun(100, func() { _ = tx.Seal(dst[:0], payload, 16) })
	if allocs > 0 {
		t.Fatalf("Seal allocated %.1f times per packet", allocs)
	}
	openDst := make([]byte, 0, 1600)
	openAllocs := testing.AllocsPerRun(100, func() {
		pkt := tx.Seal(dst[:0], payload, 16)
		if _, err := rx.Open(openDst[:0], pkt); err != nil {
			t.Fatal(err)
		}
	})
	if openAllocs > 0 {
		t.Fatalf("Seal+Open allocated %.1f times per packet", openAllocs)
	}
}

func TestSealJumboDoesNotAllocate(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "d")
	payload := make([]byte, 9000)
	dst := make([]byte, 0, 9200)
	allocs := testing.AllocsPerRun(100, func() { _ = tx.Seal(dst[:0], payload, 64) })
	if allocs > 0 {
		t.Fatalf("Jumbo Seal allocated %.1f times per packet", allocs)
	}
}

func TestWideReplayWindowHighBurstReordering(t *testing.T) {
	tx, _ := NewFastAEAD(testSecret, "d")
	rx, _ := NewFastAEAD(testSecret, "d")
	const burst = 4096
	pkts := make([][]byte, burst)
	for i := 0; i < burst; i++ {
		pkts[i] = tx.Seal(nil, []byte{byte(i)}, 0)
	}
	for i := burst - 1; i >= 0; i-- {
		if _, err := rx.Open(nil, pkts[i]); err != nil {
			t.Fatalf("reordered packet %d in %d-packet burst rejected: %v", i, burst, err)
		}
	}
}

func TestNewFastAEADRejectsEmptySecret(t *testing.T) {
	for _, s := range []string{"", "   ", "\t\n"} {
		if _, err := NewFastAEAD(s, "iran>kharej"); err == nil {
			t.Fatalf("NewFastAEAD(%q) succeeded, want error", s)
		}
	}
}

func TestTxSeqSeparationAndMonotonicSafety(t *testing.T) {
	a, err := NewFastAEAD(testSecret, "d")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewFastAEAD(testSecret, "d")
	if err != nil {
		t.Fatal(err)
	}
	if diff := b.TxSeq() - a.TxSeq(); diff < seqEpochStride {
		t.Fatalf("sequential FastAEAD txSeq separation = %d, want >= %d", diff, seqEpochStride)
	}

	// Non-positive clock values must fall back into [1<<50, 1<<62), never near MaxUint64.
	for _, neg := range []int64{0, -1, -1 << 40} {
		got := initialSeqBase(neg)
		if got < seqMinFallback || got >= seqMaxFallback {
			t.Fatalf("initialSeqBase(%d) = %#x outside [%#x, %#x)", neg, got, seqMinFallback, seqMaxFallback)
		}
	}

	// Backward clock step must still advance nextInitialTxSeq monotonically by at least seqEpochStride.
	s1 := nextInitialTxSeq(1_700_000_000_000_000_000)
	s2 := nextInitialTxSeq(1_600_000_000_000_000_000)
	if s2 < s1 || s2-s1 < seqEpochStride {
		t.Fatalf("clock rollback sequence did not advance by stride: s1=%d s2=%d", s1, s2)
	}

	// SetMinTxSeq advances forward and ignores lower values.
	cur := b.TxSeq()
	b.SetMinTxSeq(cur - 10)
	if b.TxSeq() != cur {
		t.Fatalf("SetMinTxSeq moved backward: got %d, want %d", b.TxSeq(), cur)
	}
	target := cur + 12345
	b.SetMinTxSeq(target)
	if b.TxSeq() != target {
		t.Fatalf("SetMinTxSeq did not advance: got %d, want %d", b.TxSeq(), target)
	}
}

func TestSealClearsScratchPlaintext(t *testing.T) {
	tx, err := NewFastAEAD(testSecret, "d")
	if err != nil {
		t.Fatal(err)
	}
	secretPayload := []byte("super-secret-plaintext-must-be-zeroed-before-pool-return")
	tracked := new(scratch)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	verified := false
	for attempt := 0; attempt < 128 && !verified; attempt++ {
		runtime.GC()
		for i := range tracked.plain {
			tracked.plain[i] = 0xaa
		}
		scratchPool.Put(tracked)
		_ = tx.Seal(nil, secretPayload, 0)
		if tracked.plain[0] == 0xaa {
			// Under -race, sync.Pool randomly drops Put items; retry until tracked is reused.
			continue
		}
		verified = true
		plainLen := 1 + len(secretPayload)
		for i := 0; i < plainLen; i++ {
			if tracked.plain[i] != 0 {
				t.Fatalf("scratch.plain[%d] = %#x after Seal, want 0", i, tracked.plain[i])
			}
		}
		if bytes.Contains(tracked.plain[:], secretPayload) {
			t.Fatal("scratch still contains plaintext after Seal")
		}
	}
	if !verified {
		t.Fatal("did not observe tracked scratch reuse in pool")
	}

	// Also verify SealWithAAD clears padded plaintext.
	verified = false
	for attempt := 0; attempt < 128 && !verified; attempt++ {
		runtime.GC()
		for i := range tracked.plain {
			tracked.plain[i] = 0xaa
		}
		scratchPool.Put(tracked)
		_ = tx.SealWithAAD(nil, secretPayload, 32, []byte("aad"))
		if tracked.plain[0] == 0xaa {
			continue
		}
		verified = true
		if bytes.Contains(tracked.plain[:], secretPayload) {
			t.Fatal("scratch still contains plaintext after SealWithAAD")
		}
		for i := 0; i < 1+len(secretPayload); i++ {
			if tracked.plain[i] != 0 {
				t.Fatalf("scratch.plain[%d] = %#x after SealWithAAD, want 0", i, tracked.plain[i])
			}
		}
	}
	if !verified {
		t.Fatal("did not observe tracked scratch reuse in pool for SealWithAAD")
	}
}
