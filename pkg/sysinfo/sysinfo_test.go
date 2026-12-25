package sysinfo

import (
	"testing"
	"time"
)

func TestSamplerDoesNotUnderflowOrLoseRapidRates(t *testing.T) {
	var s Sampler
	s.at = time.Now().Add(-50 * time.Millisecond)
	s.cpuIdle = 500
	s.cpuTotal = 1000
	s.rx = 100
	s.tx = 200
	s.lastRates = [2]float64{42.5, 84.5}

	snap := s.Sample()
	if snap.CPUPct < 0 || snap.CPUPct > 100 {
		t.Fatalf("CPUPct out of [0,100]: %v", snap.CPUPct)
	}
	// Rapid call (<0.2s) must preserve the previous sample timestamp and rates.
	if snap.RxRate != 42.5 || snap.TxRate != 84.5 {
		t.Fatalf("rapid Sample overwrote rates: rx=%v tx=%v", snap.RxRate, snap.TxRate)
	}
	if snap.MemTotal < snap.MemUsed || snap.SwapTotal < snap.SwapUsed || snap.DiskTotal < snap.DiskUsed {
		t.Fatalf("counter underflow detected: %+v", snap)
	}
}
