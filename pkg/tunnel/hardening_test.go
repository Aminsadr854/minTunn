package tunnel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"mintunn/pkg/catalog"
)

func TestHardeningVNIAndXFRMAndCollisionsAndEnv(t *testing.T) {
	// H-8: VXLAN VNI derived via subkey, not raw Token[:6].
	vx := iranTunnel("vxlan", "203.0.113.1")
	vx.Token = "000000" + strings.Repeat("a", 58)
	if err := Normalize(&vx, nil); err != nil {
		t.Fatal(err)
	}
	if vx.VNI == 1000 {
		t.Fatalf("VNI appears derived from raw Token[:6]: %d", vx.VNI)
	}

	// C-1: New xfrm-ipsec tunnels and backups are refused.
	dir := t.TempDir()
	st, err := catalog.LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	stubRunner(t)
	xf := iranTunnel("xfrm-ipsec", "203.0.113.1")
	if err := Create(st, &xf); err == nil {
		t.Fatal("Create accepted deprecated xfrm-ipsec")
	}
	if err := Save(st, &xf); err == nil {
		t.Fatal("Save accepted new xfrm-ipsec tunnel")
	}
	greXfb := iranTunnel("gre", "203.0.113.1")
	greXfb.BackupMethod = "xfrm-ipsec"
	if err := Normalize(&greXfb, nil); err == nil {
		t.Fatal("Normalize accepted xfrm-ipsec as BackupMethod")
	}

	// H-5: TunLocal4 == TunRemote4, partial Carrier6 override, cross-tunnel IP collisions.
	sameIP := iranTunnel("gre", "203.0.113.1")
	sameIP.TunLocal4, sameIP.TunRemote4 = "10.77.1.1", "10.77.1.1"
	if err := Normalize(&sameIP, nil); err == nil {
		t.Fatal("accepted identical TunLocal4 and TunRemote4")
	}
	first := iranTunnel("6to4", "203.0.113.1")
	first.CarrierLocal6 = "fd77:aa::1"
	if err := Normalize(&first, nil); err != nil {
		t.Fatalf("partial CarrierLocal6 override failed: %v", err)
	}
	if first.CarrierLocal6 != "fd77:aa::1" || first.CarrierRemote6 != "fd77:1::2" {
		t.Fatalf("unexpected Carrier6 values: local=%s remote=%s", first.CarrierLocal6, first.CarrierRemote6)
	}
	cross4 := iranTunnel("gre", "203.0.113.2")
	cross4.Index = 2
	cross4.TunLocal4, cross4.TunRemote4 = "10.77.9.1", first.TunLocal4
	if err := Normalize(&cross4, []catalog.TunnelConfig{first}); err == nil {
		t.Fatal("accepted cross-tunnel TunRemote4 == other.TunLocal4 collision")
	}
	cross6 := iranTunnel("6to4", "203.0.113.3")
	cross6.Index = 2
	cross6.CarrierLocal6, cross6.CarrierRemote6 = "fd77:2::1", "fd77:00aa::1"
	if err := Normalize(&cross6, []catalog.TunnelConfig{first}); err == nil {
		t.Fatal("accepted cross-tunnel Carrier6 collision")
	}

	// H-5: Port vs Ports checked for ALL modes; distinct BackupPort allocation across tunnels.
	grePort := iranTunnel("gre", "203.0.113.4")
	grePort.Port = 5555
	grePort.Ports = []string{"5555"}
	if err := Normalize(&grePort, nil); err == nil {
		t.Fatal("accepted GRE FOU tunnel forwarding its own tunnel port")
	}
	b1 := iranTunnel("gre", "203.0.113.10")
	b1.BackupMethod = "stun-turn"
	if err := Normalize(&b1, nil); err != nil {
		t.Fatal(err)
	}
	b2 := iranTunnel("gre", "203.0.113.11")
	b2.BackupMethod = "stun-turn"
	if err := Normalize(&b2, []catalog.TunnelConfig{b1}); err != nil {
		t.Fatalf("second tunnel with stun-turn backup failed: %v", err)
	}
	if b1.BackupPort == 0 || b2.BackupPort == 0 || b1.BackupPort == b2.BackupPort {
		t.Fatalf("backup ports collided: b1=%d b2=%d", b1.BackupPort, b2.BackupPort)
	}

	// H-5: DefaultName avoids colliding with custom names like ir-t2.
	custom := []catalog.TunnelConfig{{Name: "ir-443", Index: 1}, {Name: "ir-t2", Index: 3}}
	cand := catalog.TunnelConfig{Role: "iran", Index: 2, Ports: []string{"443"}}
	if got := DefaultName(cand, custom); got == "ir-443" || got == "ir-t2" {
		t.Fatalf("DefaultName collided with existing custom name: %q", got)
	}

	// M-2: WriteEnv rejects invalid names and shell metacharacters; Env escapes them.
	badName := iranTunnel("gre", "203.0.113.1")
	badName.Name = "../evil"
	if err := WriteEnv(dir, badName); err == nil {
		t.Fatal("WriteEnv accepted traversal tunnel name")
	}
	badVal := iranTunnel("gre", "203.0.113.1")
	badVal.Name = "ok1"
	badVal.SNI = `$(id)"` + "\nevil=1"
	if err := WriteEnv(dir, badVal); err == nil {
		t.Fatal("WriteEnv accepted shell metacharacters in SNI")
	}
	rendered := Env(badVal)
	if strings.Contains(rendered, "\nevil=1") || strings.Contains(rendered, `SNI="$(id)`) {
		t.Fatalf("Env did not sanitize/escape unsafe value:\n%s", rendered)
	}
}

func TestHardeningFailoverDirectionAndRestoreOnStopNextError(t *testing.T) {
	// H-2: Direct zero-interface stealth-tcp failing over to L4 tcp keeps DirectL4=true.
	tc := catalog.TunnelConfig{
		Role: "iran", Method: "stealth-tcp", LocalIP: "198.51.100.1", RemoteIP: "203.0.113.5",
		NoInterface: true, Reverse: false, BackupMethod: "tcp",
	}
	if err := Normalize(&tc, nil); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	b, err := BackupConfig(tc)
	if err != nil {
		t.Fatalf("BackupConfig: %v", err)
	}
	if !b.DirectL4 || b.Reverse || IsPassivePeer(b) != IsPassivePeer(tc) {
		t.Fatalf("Direct zero-interface backup flipped direction: %+v", b)
	}

	// M-10: switchPath restores primary even when Apply(next) AND Stop(next) both fail.
	dir := t.TempDir()
	oldDir, oldRun := FailoverDir, Run
	FailoverDir = t.TempDir()
	t.Cleanup(func() { FailoverDir, Run = oldDir, oldRun })

	st, _ := catalog.LoadStore(dir)
	var stopNextActive, restoredPrimary bool
	Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 {
			switch args[0] {
			case "is-active":
				if stopNextActive && strings.Contains(args[len(args)-1], "mintunn-engine@") {
					return "active", nil
				}
				return "inactive", errors.New("inactive")
			case "restart":
				unit := args[len(args)-1]
				if strings.HasPrefix(unit, "mintunn-engine@") {
					stopNextActive = true
					return "start failed", errors.New("start failed")
				}
				if strings.HasPrefix(unit, "mintunn@") {
					restoredPrimary = true
				}
			}
		}
		return "", nil
	}
	g := iranTunnel("gre", "203.0.113.1")
	g.Name, g.BackupMethod = "t1", "game-dtls"
	if err := Create(st, &g); err != nil {
		t.Fatal(err)
	}
	if err := SwitchMethod(dir, g, true); err == nil {
		t.Fatal("expected SwitchMethod failure")
	}
	if !restoredPrimary || OnBackup("t1") {
		t.Fatalf("primary not restored after Apply(next)+Stop(next) error: restored=%v onBackup=%v", restoredPrimary, OnBackup("t1"))
	}
}

func TestHardeningMTUStreamTLSIP6GREL2TPV3AndNoInterface(t *testing.T) {
	stTCP, _ := catalog.LookupMethod("stealth-tcp")
	stWS, _ := catalog.LookupMethod("stealth-ws")
	gre, _ := catalog.LookupMethod("gre")
	if got := RecommendedMTU(gre, 1500, 24001, 0, 1, true, false); got != 1418 {
		t.Fatalf("frp+gre TCP-MSS = %d, want 1418", got)
	}
	if got := RecommendedMTU(stTCP, 1500, 24001, 16, 1, true, false); got != 1402 {
		t.Fatalf("stealth-tcp = %d, want 1402", got)
	}
	if got := RecommendedMTU(stWS, 1500, 24001, 16, 1, true, false); got != 1393 {
		t.Fatalf("stealth-ws = %d, want 1393", got)
	}
	ip6gre, _ := catalog.LookupMethod("ip6gre")
	if got1, got4 := RecommendedMTU(ip6gre, 1500, 0, 0, 1, false, false), RecommendedMTU(ip6gre, 1500, 0, 0, 4, false, false); got1-got4 != 4 {
		t.Fatalf("ip6gre 1-lane=%d 4-lane=%d, want 4B key diff", got1, got4)
	}
	l2tp, _ := catalog.LookupMethod("l2tpv3")
	if got := RecommendedMTU(l2tp, 1500, 1701, 0, 1, false, false); got != 1450 {
		t.Fatalf("l2tpv3 UDP = %d, want 1450", got)
	}
	noIfaceTC := catalog.TunnelConfig{Method: "stealth-tcp", NoInterface: true, Reverse: true}
	if got := DefaultMTUForConfig(noIfaceTC, stTCP, 1500); got != 0 {
		t.Fatalf("NoInterface DefaultMTUForConfig = %d, want 0", got)
	}
	plainTC := catalog.TunnelConfig{Method: "stealth-tcp", Reverse: true, Padding: 16}
	tlsTC := plainTC
	tlsTC.StreamTLS, tlsTC.StreamPadding = true, 32
	if gotPlain, gotTLS := DefaultMTUForConfig(plainTC, stTCP, 1500), DefaultMTUForConfig(tlsTC, stTCP, 1500); gotPlain-gotTLS != 54 {
		t.Fatalf("StreamTLS+StreamPadding delta = %d, want 54", gotPlain-gotTLS)
	}
}

func TestHardeningConcurrentStoreLockRemoveCleanupAndLogsClamp(t *testing.T) {
	stubRunner(t)
	withTempTrafficDir(t)
	oldReady, oldL4, oldProf := EngineReadyDir, L4Dir, ProfileDir
	EngineReadyDir, L4Dir, ProfileDir = t.TempDir(), t.TempDir(), t.TempDir()
	t.Cleanup(func() { EngineReadyDir, L4Dir, ProfileDir = oldReady, oldL4, oldProf })

	dir := t.TempDir()
	if _, err := catalog.LoadStore(dir); err != nil {
		t.Fatal(err)
	}

	// C-3: Concurrent Save calls across distinct Store handles serialize cleanly without losing tunnels.
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 1; i <= 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, err := catalog.LoadStore(dir)
			if err != nil {
				errs <- err
				return
			}
			tc := iranTunnel("gre", fmt.Sprintf("203.0.113.%d", idx))
			tc.Name = fmt.Sprintf("t%d", idx)
			tc.Index = idx
			if err := Save(st, &tc); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Save failed: %v", err)
	}
	finalStore, err := catalog.LoadStore(dir)
	if err != nil || len(finalStore.Tunnels) != 8 {
		t.Fatalf("lost tunnels under concurrent Save: len=%d err=%v", len(finalStore.Tunnels), err)
	}

	// M-8: Remove cleans up EngineReadyDir/<name> and L4Dir/<dev>.
	readyFile := filepath.Join(EngineReadyDir, "t1")
	l4Sub := filepath.Join(L4Dir, Dev("t1"))
	_ = os.WriteFile(readyFile, []byte("aaaa"), 0o600)
	_ = os.MkdirAll(l4Sub, 0o700)
	_ = os.WriteFile(filepath.Join(l4Sub, "links"), []byte("1"), 0o600)
	if err := Remove(finalStore, "t1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(readyFile); !os.IsNotExist(err) {
		t.Fatal("Remove left EngineReadyDir marker behind")
	}
	if _, err := os.Stat(l4Sub); !os.IsNotExist(err) {
		t.Fatal("Remove left L4Dir directory behind")
	}

	// M-4: TrafficTotal and L4Links reject path traversal names.
	if rx, tx := TrafficTotal("../etc"); rx != 0 || tx != 0 {
		t.Fatalf("TrafficTotal accepted invalid name: %d/%d", rx, tx)
	}
	if n := L4Links("../etc"); n != 0 {
		t.Fatalf("L4Links accepted invalid name: %d", n)
	}

	// M-8: Logs clamps n < 1 to 1 and uses --unit= + --.
	var gotArgs []string
	origRun := Run
	Run = func(name string, args ...string) (string, error) {
		gotArgs = append([]string{name}, args...)
		return "ok", nil
	}
	t.Cleanup(func() { Run = origRun })
	_ = Logs(catalog.TunnelConfig{Name: "t2", Method: "gre"}, -5)
	joined := strings.Join(gotArgs, " ")
	if !strings.Contains(joined, "-n 1") || !strings.Contains(joined, "--unit=mintunn@t2.service") || !strings.HasSuffix(joined, " --") {
		t.Fatalf("unexpected Logs args: %v", gotArgs)
	}

	// H-3: ApplyAutoProfile updates txqueuelen across all lanes of multi-lane kernel tunnel.
	var ipCalls []string
	Run = func(name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
			return "enabled", nil
		}
		if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
			return "inactive", errors.New("inactive")
		}
		if name == "ip" {
			ipCalls = append(ipCalls, strings.Join(args, " "))
		}
		return "", nil
	}
	xg := iranTunnel("xgre", "203.0.113.50")
	xg.Name = "xg1"
	xg.Profile = catalog.ProfileAuto
	xg.Lanes = 3
	if err := Save(finalStore, &xg); err != nil {
		t.Fatal(err)
	}
	if err := ApplyAutoProfile(dir, xg, catalog.ProfileHyper); err != nil {
		t.Fatalf("ApplyAutoProfile xgre: %v", err)
	}
	if len(ipCalls) != 3 {
		t.Fatalf("expected 3 lane txqueuelen updates, got %v", ipCalls)
	}
}
