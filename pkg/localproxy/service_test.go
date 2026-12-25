package localproxy

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnableServiceRecoversPreviousConfigAfterRestartFailure(t *testing.T) {
	dir := Dir
	Dir = t.TempDir()
	t.Cleanup(func() { Dir = dir })

	original := "{\"enabled\":true,\"type\":\"socks5\",\"port\":1080}\n"
	if err := os.WriteFile(path(), []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	unit := filepath.Join(Dir, unitName)
	var calls []string
	failure := errors.New("simulated service restart error")
	manage := func(args ...string) error {
		calls = append(calls, args[0])
		if args[0] == "restart" && len(calls) == 4 {
			if got := Load(); got.Type != HTTP || got.Port != 2080 {
				t.Error("new config must be in place when service restart is attempted")
			}
			return failure
		}
		if args[0] == "restart" && len(calls) == 5 {
			if got := Load(); !got.Enabled || got.Type != SOCKS5 || got.Port != 1080 {
				t.Error("previous config must be in place for recovery restart")
			}
		}
		return nil
	}
	next := Config{Type: HTTP, Port: 2080, BindScope: BindLoopback}
	if err := enableService(next, unit, manage); !errors.Is(err, failure) {
		t.Fatalf("enableService returned %v, want restart failure", err)
	}
	want := []string{"is-active", "daemon-reload", "enable", "restart", "restart"}
	if !slices.Equal(calls, want) {
		t.Fatalf("service calls = %v, want %v", calls, want)
	}
	if data, err := os.ReadFile(path()); err != nil || string(data) != original {
		t.Fatalf("previous config was not restored verbatim: %v", err)
	}
}

func TestEnableServiceFailureDoesNotLeaveNewConfig(t *testing.T) {
	for _, step := range []string{"daemon-reload", "enable", "restart"} {
		t.Run(step, func(t *testing.T) {
			dir := Dir
			Dir = t.TempDir()
			t.Cleanup(func() { Dir = dir })

			unit := filepath.Join(Dir, unitName)
			var calls []string
			failure := errors.New("simulated systemctl error")
			manage := func(args ...string) error {
				calls = append(calls, args[0])
				if args[0] == step {
					return failure
				}
				return nil
			}
			next := Config{Type: HTTP, Port: 2080, BindScope: BindLoopback}
			if err := enableService(next, unit, manage); !errors.Is(err, failure) {
				t.Fatalf("enableService returned %v, want systemctl failure", err)
			}
			if _, err := os.Stat(path()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed enable left a config file: %v", err)
			}
			if step != "daemon-reload" && calls[len(calls)-1] != "disable" {
				t.Fatalf("failed enable did not disable the new service: %v", calls)
			}
		})
	}
}

func TestEnableServiceRollsBackUnitOnSaveFailure(t *testing.T) {
	origDir := Dir
	t.Cleanup(func() { Dir = origDir })

	tmp := t.TempDir()
	// Point Dir to a regular file so Save(c)'s os.MkdirAll fails.
	blocker := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	Dir = blocker

	// Case 1: unit did not exist beforehand -> removed on Save failure.
	unit := filepath.Join(tmp, unitName)
	var calls []string
	manage := func(args ...string) error {
		calls = append(calls, args[0])
		return nil
	}
	next := Config{Type: HTTP, Port: 2080, BindScope: BindLoopback}
	if err := enableService(next, unit, manage); err == nil {
		t.Fatal("expected Save failure when Dir is a regular file")
	}
	if _, err := os.Stat(unit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unit file was not removed after Save failure: %v", err)
	}

	// Case 2: unit existed beforehand -> restored verbatim on Save failure.
	previousUnit := "[Unit]\nDescription=previous\n"
	if err := os.WriteFile(unit, []byte(previousUnit), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := enableService(next, unit, manage); err == nil {
		t.Fatal("expected Save failure when Dir is a regular file")
	}
	got, err := os.ReadFile(unit)
	if err != nil || string(got) != previousUnit {
		t.Fatalf("unit file = %q (err=%v), want restored %q", got, err, previousUnit)
	}
}
