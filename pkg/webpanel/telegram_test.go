package webpanel

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"mintunn/pkg/catalog"
	"mintunn/pkg/notify"
)

const tgToken = "123456789:AAEexampleexampleexampleexample123"

func moveTelegramFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oc, os, ot := notify.ConfigPath, notify.StatePath, notify.StatusPath
	notify.ConfigPath, notify.StatePath, notify.StatusPath = filepath.Join(dir, "tg.json"), filepath.Join(dir, "tg-state.json"), filepath.Join(dir, "tg-status.json")
	t.Cleanup(func() { notify.ConfigPath, notify.StatePath, notify.StatusPath = oc, os, ot })
}

func TestTelegramSettingsNeverShowTheToken(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	res, body := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "424242", "down": true, "daily": true, "daily_at": "08:15", "lang": "en"})
	if res.StatusCode != http.StatusOK || body["token"] != "123456789:…e123" || body["chat_id"] != "424242" || body["daily_at"] != "08:15" || body["lang"] != "en" {
		t.Fatalf("save: %d %v", res.StatusCode, body)
	}
	_, body = c.do("GET", "/api/telegram", nil)
	if strings.Contains(mustJSON(body), "AAEexample") {
		t.Fatalf("the token reached the panel: %v", body)
	}
	// Saving with an empty token keeps it.
	c.do("POST", "/api/telegram", map[string]any{"token": "", "chat_id": "-100123", "down": false, "daily_at": "09:00"})
	if cfg, _ := notify.LoadConfig(); cfg.Token != tgToken || cfg.ChatID != "-100123" || cfg.Down {
		t.Fatalf("after a save without the token: %+v", cfg)
	}
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"token": "bad", "chat_id": "1"}); res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a bad token was accepted: %d", res.StatusCode)
	}
	c.do("POST", "/api/telegram", map[string]any{"remove": true})
	if cfg, _ := notify.LoadConfig(); cfg.Token != "" || cfg.ChatID != "" {
		t.Fatalf("not removed: %+v", cfg)
	}
}

func TestTelegramWorksOnAnIranServer(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)
	st.Tunnels = []catalog.TunnelConfig{{Name: "ir1", Role: "iran", Method: "gre"}}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	c.login(st.PanelCode)
	_, body := c.do("GET", "/api/telegram", nil)
	if body["iran"] != true {
		t.Fatalf("not seen as Iran: %v", body)
	}
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "1", "lang": "fa"}); res.StatusCode != http.StatusOK {
		t.Fatalf("Iran could not save alerts: %d", res.StatusCode)
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestSecurityHeadersNeverTriggerHostIPLookupAndInvalidatesOnSave(t *testing.T) {
	moveTelegramFiles(t)
	var hostCalls atomic.Int32
	origHost := notify.PanelHostFunc
	notify.PanelHostFunc = func() string {
		hostCalls.Add(1)
		return "203.0.113.10"
	}
	t.Cleanup(func() { notify.PanelHostFunc = origHost })

	c, st, _ := setup(t)
	c.login(st.PanelCode)
	// Save telegram config without HTTPS Mini App URL (plain HTTP panel).
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "424242"}); res.StatusCode != http.StatusOK {
		t.Fatalf("save telegram: %d", res.StatusCode)
	}
	hostCalls.Store(0)
	// Multiple requests through securityHeaders must never call notify.PanelHostFunc.
	for i := 0; i < 3; i++ {
		res, _ := c.do("GET", "/", nil)
		if res.Header.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("expected X-Frame-Options: DENY, got %q", res.Header.Get("X-Frame-Options"))
		}
	}
	if n := hostCalls.Load(); n != 0 {
		t.Fatalf("securityHeaders triggered %d PanelHostFunc calls, want 0", n)
	}
	// Saving HTTPS MiniAppURL invalidates cache immediately.
	if res, _ := c.do("POST", "/api/telegram", map[string]any{"chat_id": "424242", "mini_app_url": "https://panel.example.com/p/"}); res.StatusCode != http.StatusOK {
		t.Fatalf("save mini_app_url: %d", res.StatusCode)
	}
	res, _ := c.do("GET", "/", nil)
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "https://web.telegram.org") {
		t.Fatalf("cache not invalidated after /api/telegram save: CSP=%q", res.Header.Get("Content-Security-Policy"))
	}
}

func TestHandleTelegramFailsClosedOnCorruptConfig(t *testing.T) {
	moveTelegramFiles(t)
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	if err := os.WriteFile(notify.ConfigPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, _ := c.do("POST", "/api/telegram", map[string]any{"token": tgToken, "chat_id": "424242"})
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("corrupt telegram config was overwritten instead of failing closed: %d", res.StatusCode)
	}
}
