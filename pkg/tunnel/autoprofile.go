package tunnel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"mintunn/pkg/atomicfile"
	"mintunn/pkg/catalog"
)

// ProfileDir holds the live runtime tier ("eco", "turbo", or "hyper") chosen by
// mintunn-agent for each tunnel configured with Profile == "auto". Tests override it.
var ProfileDir = "/etc/mintunn/profile"

func liveProfilePath(name string) string {
	return filepath.Join(ProfileDir, name)
}

// LiveProfile returns the concrete runtime performance tier ("eco", "turbo",
// or "hyper") currently active for tc. For non-AUTO tunnels it returns the
// configured profile; for AUTO tunnels it reads the agent's live tier file
// (defaulting to "eco" when idle/uninitialized).
func LiveProfile(tc catalog.TunnelConfig) string {
	cfg := catalog.EffectiveProfile(tc)
	if cfg != catalog.ProfileAuto {
		return cfg
	}
	if !validName(tc.Name) {
		return catalog.ProfileEco
	}
	b, err := os.ReadFile(liveProfilePath(tc.Name))
	if err != nil {
		return catalog.ProfileEco
	}
	return catalog.ResolvedProfile(catalog.ProfileAuto, string(b))
}

// DisplayProfile formats tc's profile with its live runtime tier when AUTO.
func DisplayProfile(tc catalog.TunnelConfig) string {
	return catalog.DisplayProfile(catalog.EffectiveProfile(tc), LiveProfile(tc))
}

// SetLiveProfile atomically persists the current auto-selected tier for name.
func SetLiveProfile(name, tier string) error {
	if !validName(name) {
		return fmt.Errorf("invalid tunnel name %q", name)
	}
	clean := catalog.ResolvedProfile(catalog.ProfileAuto, tier)
	if err := os.MkdirAll(ProfileDir, 0o700); err != nil {
		return err
	}
	path := liveProfilePath(name)
	f, err := os.CreateTemp(ProfileDir, ".prof-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.WriteString(clean + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(tmp, path)
}

// ClearLiveProfile removes any persisted auto-profile state for name.
func ClearLiveProfile(name string) {
	if validName(name) {
		_ = os.Remove(liveProfilePath(name))
	}
}

// ApplyAutoProfile updates a running AUTO tunnel to tier ("eco", "turbo", or
// "hyper") without mutating its configured Profile ("auto") in state.json.
// For pure kernel tunnels it updates txqueuelen live with zero packet drop;
// for userspace engine tunnels it rewrites the env file and restarts the unit.
func ApplyAutoProfile(storeDir string, tc catalog.TunnelConfig, tier string) error {
	unlock, err := lockConfigChange(storeDir, tc.Name)
	if err != nil {
		return err
	}
	defer unlock()

	store, err := catalog.LoadStore(storeDir)
	if err != nil {
		return err
	}
	actual, ok := store.Find(tc.Name)
	stored, _ := json.Marshal(actual)
	expected, err := json.Marshal(tc)
	if !ok || err != nil || !bytes.Equal(stored, expected) {
		return fmt.Errorf("%s configuration changed during auto-profile update", tc.Name)
	}
	if catalog.EffectiveProfile(actual) != catalog.ProfileAuto {
		return fmt.Errorf("%s is no longer configured for auto profile", actual.Name)
	}
	out, _ := Run("systemctl", "is-enabled", "--", Unit(actual))
	if strings.TrimSpace(out) != "enabled" {
		return fmt.Errorf("%s is no longer enabled", actual.Name)
	}

	prevRaw, prevReadErr := os.ReadFile(liveProfilePath(actual.Name))
	prevHadProfile := prevReadErr == nil
	prevTier := catalog.ResolvedProfile(catalog.ProfileAuto, string(prevRaw))
	prevEff := Effective(actual)

	rollback := func(cause error) error {
		var errs []error
		if cause != nil {
			errs = append(errs, cause)
		}
		if prevHadProfile {
			if rbErr := SetLiveProfile(actual.Name, prevTier); rbErr != nil {
				errs = append(errs, rbErr)
			}
		} else {
			ClearLiveProfile(actual.Name)
		}
		if envErr := WriteEnv(storeDir, prevEff); envErr != nil {
			errs = append(errs, envErr)
		}
		return errors.Join(errs...)
	}

	clean := catalog.ResolvedProfile(catalog.ProfileAuto, tier)
	if err := SetLiveProfile(actual.Name, clean); err != nil {
		return err
	}
	eff := Effective(actual)
	m, ok := catalog.LookupMethod(eff.Method)
	if !ok {
		return rollback(fmt.Errorf("unknown method %q", eff.Method))
	}
	// Pure kernel tunnel (no userspace engine): scale txqueuelen live with zero restart.
	if !m.Userspace && !eff.Reverse && !eff.Carrier {
		txq := "4000"
		switch clean {
		case catalog.ProfileTurbo:
			txq = "10000"
		case catalog.ProfileHyper:
			txq = "20000"
		}
		if err := WriteEnv(storeDir, eff); err != nil {
			return rollback(err)
		}
		lanes := max(eff.Lanes, 1)
		if eff.Method == "xgre-ip" {
			_, _ = Run("ip", "link", "set", "dev", Dev(actual.Name), "txqueuelen", txq)
			for i := 0; i < lanes; i++ {
				dev := Dev(actual.Name) + "-x"
				if i > 0 {
					dev = fmt.Sprintf("%s-x.%d", Dev(actual.Name), i)
				}
				_, _ = Run("ip", "link", "set", "dev", dev, "txqueuelen", txq)
			}
			return nil
		}
		for i := 0; i < lanes; i++ {
			dev := Dev(actual.Name)
			if i > 0 {
				dev = fmt.Sprintf("%s.%d", Dev(actual.Name), i)
			}
			_, _ = Run("ip", "link", "set", "dev", dev, "txqueuelen", txq)
		}
		return nil
	}
	// Userspace / carrier tunnel: rewrite .env with the resolved runtime tier and restart.
	if err := WriteEnv(storeDir, eff); err != nil {
		return rollback(err)
	}
	var applyErr error
	if strings.HasPrefix(Unit(actual), "mintunn-engine@") {
		applyErr = systemctl("restart", "--", Unit(actual))
	} else {
		applyErr = Apply(actual)
	}
	if applyErr != nil {
		return rollback(applyErr)
	}
	return nil
}
