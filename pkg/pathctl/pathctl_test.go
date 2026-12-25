package pathctl

import (
	"sync"
	"testing"
	"time"
)

func TestSlowStartGrowsAndCutsOnQueue(t *testing.T) {
	st := newCtlState(4096)
	now := time.Now()
	w0 := st.w
	// Clear path grows during slow start.
	for i := 0; i < 8; i++ {
		now = now.Add(25 * time.Millisecond)
		st.decide(ctlInput{now: now, dt: 25 * time.Millisecond, sample: true, srtt: 30 * time.Millisecond, cur: 30 * time.Millisecond, base: 30 * time.Millisecond})
	}
	if st.w <= w0 {
		t.Fatalf("window did not grow in slow start: %v <= %v", st.w, w0)
	}
	beforeCut := st.w
	// Spike RTT past base + slack (30ms + 25ms = 55ms).
	now = now.Add(25 * time.Millisecond)
	st.decide(ctlInput{now: now, dt: 25 * time.Millisecond, sample: true, srtt: 95 * time.Millisecond, cur: 95 * time.Millisecond, base: 30 * time.Millisecond})
	if st.slow {
		t.Fatal("expected slow start to exit on queuing delay")
	}
	if st.w >= beforeCut || st.cuts != 1 {
		t.Fatalf("expected cut: before=%v after=%v cuts=%d", beforeCut, st.w, st.cuts)
	}
}

func TestLocalOverflowCutsOnlyPastShareThreshold(t *testing.T) {
	st := newCtlState(4096)
	now := time.Now()
	st.restartSpan(ctlInput{now: now, tx: 0, sent: 0})
	// 2 drops in 1000 is below txErrsCut (3).
	if st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 2, sent: 1000}) {
		t.Fatal("2 drops should not trigger overflow")
	}
	// 3 drops in 10000 is 0.03%, below 1% threshold.
	if st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 3, sent: 10000}) {
		t.Fatal("0.03% drops should not trigger overflow")
	}
	// 5 drops in 200 is ~2.4%, must trigger overflow.
	if !st.overflow(ctlInput{now: now.Add(50 * time.Millisecond), tx: 5, sent: 200}) {
		t.Fatal("2.4% drops must trigger overflow")
	}
}

func TestBatchingHysteresis(t *testing.T) {
	tick := 10 * time.Millisecond
	if batchingFor(true, false, 0, tick) {
		t.Fatal("no sample must disable batching")
	}
	if batchingFor(true, true, 4*time.Millisecond, tick) {
		t.Fatal("short LAN base RTT must disable batching")
	}
	if !batchingFor(false, true, 12*time.Millisecond, tick) {
		t.Fatal("WAN base RTT >= tick must enable batching")
	}
	// Hysteresis zone (5ms..10ms) keeps previous state.
	if !batchingFor(true, true, 7*time.Millisecond, tick) {
		t.Fatal("hysteresis did not preserve true")
	}
	if batchingFor(false, true, 7*time.Millisecond, tick) {
		t.Fatal("hysteresis did not preserve false")
	}
}

func TestReceiveBatchingRequiresSustainedLoad(t *testing.T) {
	var load receiveBatching
	var received uint64
	for _, tt := range []struct {
		name    string
		bytes   uint64
		elapsed time.Duration
		batch   bool
	}{
		{"sparse traffic", 1200, 25 * time.Millisecond, false},
		{"single burst", 40_000, 25 * time.Millisecond, false},
		{"idle after burst", 0, 25 * time.Millisecond, false},
		{"first sustained sample", 40_000, 25 * time.Millisecond, false},
		{"delayed sample below threshold", 40_000, 50 * time.Millisecond, false},
		{"first full-rate sample", 40_000, 25 * time.Millisecond, false},
		{"second full-rate sample", 40_000, 25 * time.Millisecond, true},
		{"within hysteresis band", 20_000, 25 * time.Millisecond, true},
		{"return to sparse traffic", 1200, 25 * time.Millisecond, false},
	} {
		received += tt.bytes
		if got := load.update(received, tt.elapsed); got != tt.batch {
			t.Fatalf("%s: batching = %v, want %v", tt.name, got, tt.batch)
		}
	}
}

type fakeSession struct {
	mu         sync.Mutex
	srtt       int32
	snd, rcv   int
	writeDelay bool
}

func (f *fakeSession) GetSRTT() int32 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.srtt
}
func (f *fakeSession) SetWindowSize(s, r int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snd, f.rcv = s, r
}
func (f *fakeSession) SetACKNoDelay(bool) {}
func (f *fakeSession) SetWriteDelay(d bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writeDelay = d
}
func (f *fakeSession) window() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snd, f.rcv
}

func TestControllerHoldsWindowWhileIdle(t *testing.T) {
	s := &fakeSession{srtt: 20}
	ctl := New(Config{
		Ceiling:      1024,
		Rcv:          1024,
		Tick:         10 * time.Millisecond,
		WantBatching: true,
		Active:       func() bool { return false },
		Sessions:     func() ([]Session, uint64, uint64) { return []Session{s}, 0, 0 },
	})
	done := make(chan struct{})
	go ctl.Run(done)
	time.Sleep(100 * time.Millisecond)
	close(done)
	if got := ctl.Window(); got != startWindow {
		t.Fatalf("idle window grew from %d to %d", startWindow, got)
	}
	if s.writeDelay {
		t.Fatal("expected WriteDelay to remain disabled")
	}
}

func TestSlowStartRequiresSampleAndSeedsTxSpan(t *testing.T) {
	st := newCtlState(4096)
	now := time.Now()
	w0 := st.w
	// Without an SRTT sample, slow start must not blindly grow and historical tx drops must not trip overflow.
	st.decide(ctlInput{now: now, dt: 25 * time.Millisecond, sample: false, tx: 50, sent: 100})
	if st.w != w0 || st.cuts != 0 || !st.slow {
		t.Fatalf("unexpected change without sample: w=%v cuts=%d slow=%v", st.w, st.cuts, st.slow)
	}
}

func TestDelayFilterExpiresBucketsAcrossIdleGap(t *testing.T) {
	var f delayFilter
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f.add(now, 25*time.Millisecond, 10*time.Millisecond)
	if f.base != 10*time.Millisecond {
		t.Fatalf("initial base = %v", f.base)
	}
	// Jump past the entire baseWindow (20s); old 10ms bucket must expire.
	now = now.Add(30 * time.Second)
	f.add(now, 30*time.Second, 80*time.Millisecond)
	if f.base != 80*time.Millisecond {
		t.Fatalf("stale bucket did not expire: base = %v, want 80ms", f.base)
	}
}

func TestReceiveBatchingGuardsUnderflowAndZeroElapsed(t *testing.T) {
	var b receiveBatching
	b.update(100_000, 25*time.Millisecond)
	if b.update(100_000, 0) {
		t.Fatal("zero elapsed enabled batching")
	}
	// Counter reset must not underflow into huge rate.
	if b.update(10, 25*time.Millisecond) {
		t.Fatal("counter reset enabled batching via underflow")
	}
}

func TestControllerAppliesWindowToNewlyConnectedSession(t *testing.T) {
	var mu sync.Mutex
	s1 := &fakeSession{srtt: 0}
	s2 := &fakeSession{srtt: 0}
	sessions := []Session{s1}
	ctl := New(Config{
		Ceiling: 1024,
		Rcv:     1024,
		Tick:    10 * time.Millisecond,
		Sessions: func() ([]Session, uint64, uint64) {
			mu.Lock()
			defer mu.Unlock()
			return append([]Session(nil), sessions...), 0, 0
		},
	})
	done := make(chan struct{})
	go ctl.Run(done)
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	sessions = []Session{s1, s2}
	mu.Unlock()
	time.Sleep(60 * time.Millisecond)
	close(done)
	if snd, rcv := s2.window(); snd != startWindow || rcv != 1024 {
		t.Fatalf("new session did not receive active window: snd=%d rcv=%d", snd, rcv)
	}
}
