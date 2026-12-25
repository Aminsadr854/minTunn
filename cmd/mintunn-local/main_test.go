package main

import (
	"strings"
	"testing"
	"time"
)

func TestFakeRunJournalctlAndMultiUnitSystemctl(t *testing.T) {
	mu.Lock()
	units = map[string]string{}
	starts = map[string]time.Time{}
	mu.Unlock()

	// Must not panic when journalctl has 0 or 1 args.
	if out, err := fakeRun("journalctl"); err != nil || out != "-- No entries --" {
		t.Fatalf("journalctl 0 args: out=%q err=%v", out, err)
	}
	if out, err := fakeRun("journalctl", "--no-pager"); err != nil || out != "-- No entries --" {
		t.Fatalf("journalctl 1 arg: out=%q err=%v", out, err)
	}

	// Start u1, keep u2 inactive, verify multi-unit is-active and show -p.
	if _, err := fakeRun("systemctl", "restart", "--", "mintunn@u1.service"); err != nil {
		t.Fatalf("restart u1: %v", err)
	}
	out, err := fakeRun("systemctl", "is-active", "--", "mintunn@u1.service", "mintunn@u2.service")
	if err == nil || out != "active\ninactive" {
		t.Fatalf("multi-unit is-active: out=%q err=%v", out, err)
	}
	if out, err := fakeRun("systemctl", "is-active", "--quiet", "--", "mintunn@u1.service"); err != nil || out != "" {
		t.Fatalf("quiet is-active active unit: out=%q err=%v", out, err)
	}

	ts, err := fakeRun("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", "--", "mintunn@u1.service")
	if err != nil || strings.TrimSpace(ts) == "" {
		t.Fatalf("show ActiveEnterTimestamp: out=%q err=%v", ts, err)
	}
	mono, err := fakeRun("systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", "--", "mintunn@u1.service")
	if err != nil || strings.TrimSpace(mono) == "" {
		t.Fatalf("show ActiveEnterTimestampMonotonic: out=%q err=%v", mono, err)
	}

	// Logs call as invoked by pkg/tunnel.Logs (--unit=...).
	logs, err := fakeRun("journalctl", "--no-pager", "-o", "short-iso", "-n", "20", "--unit=mintunn@u1.service", "--")
	if err != nil || !strings.Contains(logs, "mintunn@u1") {
		t.Fatalf("journalctl --unit=...: out=%q err=%v", logs, err)
	}

	code1, err := generateLoginCode()
	if err != nil || len(code1) < 16 {
		t.Fatalf("generateLoginCode: %q %v", code1, err)
	}
	code2, err := generateLoginCode()
	if err != nil || code2 == code1 {
		t.Fatalf("generateLoginCode produced duplicate: %q", code2)
	}
}
