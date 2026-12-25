package main

import (
	"strings"
	"testing"

	"mintunn/pkg/catalog"
	"mintunn/pkg/tunnel"
)

func TestRunTunnelCommandNormalizationAndStop(t *testing.T) {
	oldDir, oldRun := storeDir, tunnel.Run
	storeDir = t.TempDir()
	var calls [][]string
	tunnel.Run = func(name string, args ...string) (string, error) {
		calls = append(calls, append([]string{name}, args...))
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "inactive", errInactive
		}
		return "", nil
	}
	t.Cleanup(func() { storeDir, tunnel.Run = oldDir, oldRun })

	st, err := catalog.LoadStore(storeDir)
	if err != nil {
		t.Fatal(err)
	}
	tc := catalog.TunnelConfig{Name: "t1", Role: "iran", Method: "dtls-1.3", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5", Port: 24001}
	if err := tunnel.Create(st, &tc); err != nil {
		t.Fatal(err)
	}
	calls = nil

	// Mixed-case "DOWN" must normalize and invoke tunnel.Stop (stopping both units).
	if err := runTunnelCommand("DOWN", tc.Name); err != nil {
		t.Fatalf("runTunnelCommand(DOWN): %v", err)
	}
	var stoppedEngine, stoppedKernel bool
	for _, c := range calls {
		line := strings.Join(c, " ")
		if strings.Contains(line, "disable --now") && strings.Contains(line, "mintunn-engine@"+tc.Name+".service") {
			stoppedEngine = true
		}
		if strings.Contains(line, "disable --now") && strings.Contains(line, "mintunn@"+tc.Name+".service") {
			stoppedKernel = true
		}
	}
	if !stoppedEngine || !stoppedKernel {
		t.Fatalf("down did not stop both units via tunnel.Stop: calls=%v", calls)
	}

	// Unknown command must return an error.
	if err := runTunnelCommand("bogus", tc.Name); err == nil {
		t.Fatal("unknown command succeeded")
	}

	// Verify UpdatePeer and UpdateProfile work cleanly with internal store locking (no deadlock).
	updated, oldIP, err := tunnel.UpdatePeer(st, tc.Name, "203.0.113.9")
	if err != nil || oldIP != "203.0.113.5" || updated.RemoteIP != "203.0.113.9" {
		t.Fatalf("UpdatePeer: got (%+v, %q, %v)", updated, oldIP, err)
	}
	profTC, err := tunnel.UpdateProfile(st, tc.Name, "turbo")
	if err != nil || profTC.Profile != "turbo" {
		t.Fatalf("UpdateProfile: got (%+v, %v)", profTC, err)
	}
}

var errInactive = errorString("inactive")

type errorString string

func (e errorString) Error() string { return string(e) }
