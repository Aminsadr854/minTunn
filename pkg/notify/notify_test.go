package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/tunnel"
	"mintunn/pkg/version"
)

const testToken = "123456789:AAEexampleexampleexampleexample123"

type fakeAPI struct {
	mu     sync.Mutex
	calls  []call
	status int
}

type call struct {
	method string
	params map[string]any
}

func (f *fakeAPI) serve(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]
		var p map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &p)
		f.mu.Lock()
		f.calls = append(f.calls, call{method, p})
		status := f.status
		f.mu.Unlock()
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":7}}`))
	}))
	old := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = old; srv.Close() })
}

func (f *fakeAPI) sent(method string) []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []call
	for _, c := range f.calls {
		if c.method == method {
			out = append(out, c)
		}
	}
	return out
}

type rig struct {
	n       *Notifier
	now     time.Time
	alive   map[string]bool
	probe   map[string]bool
	probed  map[string]int
	tunnels []catalog.TunnelConfig
}

func newRig(t *testing.T, mut func(*Config), tunnels ...catalog.TunnelConfig) *rig {
	t.Helper()
	dir := t.TempDir()
	ConfigPath, StatePath, StatusPath = filepath.Join(dir, "telegram.json"), filepath.Join(dir, "telegram-state.json"), filepath.Join(dir, "telegram-status.json")
	configure(t, func(c *Config) {
		c.Lang = "en"
		if mut != nil {
			mut(c)
		}
	})
	st, _ := catalog.LoadStore(dir)
	st.Tunnels = tunnels
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	r := &rig{
		now:    time.Date(2026, 11, 8, 8, 0, 0, 0, time.UTC),
		alive:  map[string]bool{},
		probe:  map[string]bool{},
		probed: map[string]int{},
	}
	for _, tc := range tunnels {
		r.alive[tc.Name] = true
		r.probe[tc.Name] = false
	}
	n := New(dir, func(tc catalog.TunnelConfig) bool { return r.alive[tc.Name] }, func(catalog.TunnelConfig) bool { return true })
	n.Probe = func(tc catalog.TunnelConfig) bool {
		r.probed[tc.Name]++
		return r.probe[tc.Name]
	}
	n.Now = func() time.Time { return r.now }
	n.Host = "kh-1"
	n.BootID = func() string { return "boot-a" }
	n.OnBackup = func(string) bool { return false }
	n.Traffic = func(string) (uint64, uint64) { return 3 << 30, 1 << 30 }
	r.n = n
	return r
}

func configure(t *testing.T, mut func(*Config)) {
	t.Helper()
	c := DefaultConfig()
	c.Token, c.ChatID = testToken, "424242"
	if mut != nil {
		mut(&c)
	}
	if err := SaveConfig(c); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) drain() []string {
	var out []string
	for {
		select {
		case m := <-r.n.out:
			out = append(out, m.text)
		default:
			return out
		}
	}
}

func (r *rig) run(d time.Duration) {
	for end := r.now.Add(d); r.now.Before(end); r.now = r.now.Add(tick) {
		r.n.Step()
	}
}

var kharej = catalog.TunnelConfig{Name: "kh443", Role: "kharej", Method: "gre", BackupMethod: "quic-v1", TunRemote4: "10.77.1.1"}

func TestDownAndBackUpAlerts(t *testing.T) {
	r := newRig(t, nil, kharej)
	r.run(time.Minute)
	if msgs := r.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "is up") {
		t.Fatalf("start: %q", msgs)
	}
	r.alive["kh443"] = false
	r.probe["kh443"] = false
	r.run(40 * time.Second)
	if msgs := r.drain(); len(msgs) != 0 {
		t.Fatalf("alert before 45 s: %q", msgs)
	}
	r.run(3 * time.Minute)
	msgs := r.drain()
	if len(msgs) != 1 || !strings.Contains(msgs[0], "kh443</b> is down") || !strings.Contains(msgs[0], "quic-v1") {
		t.Fatalf("one down alert with the failover note: %q", msgs)
	}
	if r.probed["kh443"] == 0 {
		t.Fatal("expected active data probe before reporting down")
	}
	r.alive["kh443"] = true
	r.run(10 * time.Second)
	if msgs := r.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "back up after") {
		t.Fatalf("back up: %q", msgs)
	}
}

// Idle tunnel regression test: when passive Alive() is false (no traffic
// passing) but the active data probe succeeds, the bot must NOT declare the
// tunnel disconnected.
func TestIdleTunnelSavedByActiveDataProbe(t *testing.T) {
	r := newRig(t, nil, kharej)
	r.run(time.Minute)
	r.drain() // clear start message

	// Simulate idle tunnel: passive Alive is false, but active data probe succeeds.
	r.alive["kh443"] = false
	r.probe["kh443"] = true
	r.run(5 * time.Minute)
	if msgs := r.drain(); len(msgs) != 0 {
		t.Fatalf("idle tunnel falsely reported as down: %q", msgs)
	}
	if r.probed["kh443"] == 0 {
		t.Fatal("active data probe was not called for idle tunnel")
	}

	// Now simulate real outage: active data probe also fails.
	r.probe["kh443"] = false
	r.run(time.Minute)
	if msgs := r.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "is down") {
		t.Fatalf("expected down alert once active probe also failed, got %q", msgs)
	}
}

func TestDownAlertsCanBeTurnedOff(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Down, c.Restart = false, false }, kharej)
	r.alive["kh443"] = false
	r.run(5 * time.Minute)
	if msgs := r.drain(); len(msgs) != 0 {
		t.Fatalf("sent with the alerts off: %q", msgs)
	}
}

func TestStartMessageSaysWhy(t *testing.T) {
	r := newRig(t, nil)
	if err := writeJSON(StatePath, state{Version: "0.9.0", BootID: "boot-a"}, 0o600); err != nil {
		t.Fatal(err)
	}
	r.n.Step()
	if msgs := r.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "updated from 0.9.0 to "+version.Version) {
		t.Fatalf("after an update: %q", msgs)
	}

	r2 := newRig(t, nil)
	_ = writeJSON(StatePath, state{Version: version.Version, BootID: "boot-old"}, 0o600)
	r2.n.Step()
	if msgs := r2.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "rebooted") {
		t.Fatalf("after a reboot: %q", msgs)
	}
}

func TestDailyReportOnceADay(t *testing.T) {
	r := newRig(t, func(c *Config) { c.Restart, c.DailyAt = false, "09:30" }, kharej)
	r.run(time.Hour)
	if msgs := r.drain(); len(msgs) != 0 {
		t.Fatalf("report before 09:30: %q", msgs)
	}
	r.run(time.Hour)
	msgs := r.drain()
	if len(msgs) != 1 || !strings.Contains(msgs[0], "<pre>") || !strings.Contains(msgs[0], "kh443") || !strings.Contains(msgs[0], "3.0G") || !strings.Contains(msgs[0], "TOTAL Σ") {
		t.Fatalf("one report: %q", msgs)
	}
	r.run(20 * time.Hour)
	if msgs := r.drain(); len(msgs) != 0 {
		t.Fatalf("a second report the same day: %q", msgs)
	}
	r.run(4 * time.Hour)
	if msgs := r.drain(); len(msgs) != 1 || !strings.Contains(msgs[0], "Δ ↓0B") {
		t.Fatalf("next day: %q", msgs)
	}
}

func TestFailoverAlert(t *testing.T) {
	r := newRig(t, nil, kharej)
	r.n.Step()
	r.drain()
	r.n.Failover(kharej, true, "no answer from 10.77.1.1 for 45s")
	r.n.Failover(kharej, false, "hourly retry of the primary method")
	msgs := r.drain()
	if len(msgs) != 2 || !strings.Contains(msgs[0], "switched to quic-v1") || !strings.Contains(msgs[1], "switched to gre") {
		t.Fatalf("failover alerts: %q", msgs)
	}
}

func TestBotButtonsAnswerOnlyTheConfiguredChat(t *testing.T) {
	api := &fakeAPI{}
	api.serve(t)
	r := newRig(t, nil, kharej)
	r.n.Step()
	bot := NewBot(testToken)
	ctx := context.Background()

	r.n.Handle(ctx, bot, Update{Message: &Message{Chat: Chat{ID: 99}, From: &User{ID: 99}, Text: "/status"}})
	r.n.Handle(ctx, bot, Update{Message: &Message{Chat: Chat{ID: 99}, From: &User{ID: 99}, Text: "/start"}})
	if s := api.sent("sendMessage"); len(s) != 1 || !strings.Contains(s[0].params["text"].(string), "<code>99</code>") || strings.Contains(s[0].params["text"].(string), "kh443") {
		t.Fatalf("stranger: %+v", s)
	}
	r.n.Handle(ctx, bot, Update{Callback: &Callback{ID: "c1", From: &User{ID: 99}, Data: "x:down", Message: &Message{MessageID: 5, Chat: Chat{ID: 99}}}})
	if c, _ := LoadConfig(); !c.Down {
		t.Fatal("a stranger turned an alert off")
	}

	// Missing From (fromID == 0) and group chats (chatID < 0) must be rejected even for admin user IDs.
	r.n.Handle(ctx, bot, Update{Callback: &Callback{ID: "c1b", Data: "x:down", Message: &Message{MessageID: 5, Chat: Chat{ID: 424242}}}})
	r.n.Handle(ctx, bot, Update{Callback: &Callback{ID: "c1c", From: &User{ID: 424242}, Data: "x:down", Message: &Message{MessageID: 5, Chat: Chat{ID: -100123456}}}})
	if c, _ := LoadConfig(); !c.Down {
		t.Fatal("callback without From or from group chat modified config")
	}

	r.n.Handle(ctx, bot, Update{Callback: &Callback{ID: "c2", From: &User{ID: 424242}, Data: "x:down", Message: &Message{MessageID: 5, Chat: Chat{ID: 424242}}}})
	if c, _ := LoadConfig(); c.Down {
		t.Fatal("the owner's button did not turn the alert off")
	}
	edits := api.sent("editMessageText")
	if len(edits) != 1 || !strings.Contains(mustJSON(edits[0].params["reply_markup"]), "⬜ Tunnel down / up") {
		t.Fatalf("keyboard not redrawn: %+v", edits)
	}
	r.n.Handle(ctx, bot, Update{Message: &Message{Chat: Chat{ID: 424242}, From: &User{ID: 424242}, Text: "/status@CtBot"}})
	rich := api.sent("sendRichMessage")
	if len(rich) == 0 || !strings.Contains(mustJSON(rich[len(rich)-1].params["rich_message"]), "kh443") {
		t.Fatalf("/status rich: %+v", rich)
	}
}

func TestConflictIsReported(t *testing.T) {
	api := &fakeAPI{status: http.StatusConflict}
	api.serve(t)
	_, err := NewBot(testToken).Updates(context.Background(), 0, time.Second)
	if !Conflict(err) {
		t.Fatalf("409 not seen as a conflict: %v", err)
	}
}

func TestErrorsNeverShowTheToken(t *testing.T) {
	old := APIBase
	APIBase = "http://127.0.0.1:1"
	defer func() { APIBase = old }()
	_, err := NewBot(testToken).Send(context.Background(), "1", "x", nil)
	if err == nil || strings.Contains(err.Error(), testToken) || strings.Contains(err.Error(), "AAEexample") {
		t.Fatalf("error leaks the token: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	c := DefaultConfig()
	c.Token, c.ChatID = testToken, "-1001234567890"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if m := c.MaskedToken(); m != "123456789:…e123" {
		t.Fatalf("masked %q", m)
	}
	for _, bad := range []Config{
		{Token: "nope", ChatID: "1", DailyAt: "09:00"},
		{Token: testToken, ChatID: "chat; rm", DailyAt: "09:00"},
		{Token: testToken, ChatID: "1", DailyAt: "25:00"},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestConfigFileStaysPrivate(t *testing.T) {
	dir := t.TempDir()
	ConfigPath = filepath.Join(dir, "telegram.json")
	if err := os.WriteFile(ConfigPath+".tmp", []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := DefaultConfig()
	c.Token, c.ChatID = testToken, "1"
	if err := SaveConfig(c); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".telegram.json-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
}

func TestSecurityHardeningHTMLConfigBackupAndRace(t *testing.T) {
	// 1. MaskedToken short token safety.
	for _, tok := range []string{"", "a", "ab", "abc", "a:b", "123456"} {
		_ = (Config{Token: tok}).MaskedToken()
	}

	// 2. ResolvePanelURL IPv6 bracketing on port 80/443 and leading slash on base_path.
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "panel.json"), []byte(`{"base_path":"panel-x","domain":"2001:db8::1","cert_file":"/tmp/c.pem"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"panel_port":443}`), 0o600)
	if u, https := ResolvePanelURL(dir, Config{}); u != "https://[2001:db8::1]/panel-x/" || !https {
		t.Fatalf("IPv6 HTTPS ResolvePanelURL = (%q, %v)", u, https)
	}
	_ = os.WriteFile(filepath.Join(dir, "panel.json"), []byte(`{"base_path":"panel-x","domain":"2001:db8::1"}`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "state.json"), []byte(`{"panel_port":80}`), 0o600)
	if u, https := ResolvePanelURL(dir, Config{}); u != "http://[2001:db8::1]/panel-x/" || https {
		t.Fatalf("IPv6 HTTP ResolvePanelURL = (%q, %v)", u, https)
	}

	// 3. Telegram HTML sanitizer & stripper edge cases.
	if got := sanitizeTelegramHTML(`x < y <b>ok</b> &#123; &#x1F600;`); got != `x &lt; y <b>ok</b> &#123; &#x1F600;` {
		t.Fatalf("stray '<' or numeric entities mishandled: %q", got)
	}
	if got := sanitizeTelegramHTML(`<a href="https://example.com?a=1&amp;b=2">link</a>`); got != `<a href="https://example.com?a=1&amp;b=2">link</a>` {
		t.Fatalf("escaped href double-escaped: %q", got)
	}
	if got := sanitizeTelegramHTML(`<a href="https://a.example"><a href="https://b.example">in</a></a>`); strings.Count(got, "<a ") != 1 {
		t.Fatalf("nested <a> allowed: %q", got)
	}
	if got := sanitizeTelegramHTML(`<code><b>x</b></code>`); got != `<code>&lt;b&gt;x&lt;/b&gt;</code>` {
		t.Fatalf("formatting tag allowed inside <code>: %q", got)
	}
	if got := stripTelegramHTML(`<b>1 &lt; 2 &amp; 3</b>`); got != `1 < 2 & 3` {
		t.Fatalf("stripTelegramHTML did not unescape entities: %q", got)
	}

	// 4. OwnerID preserved when adding a numerically smaller admin ID.
	cfg := DefaultConfig()
	cfg.Token = testToken
	cfg.ChatID = "5000"
	if err := cfg.AddAdmin(100); err != nil {
		t.Fatal(err)
	}
	if cfg.EffectiveOwnerID() != 5000 {
		t.Fatalf("smaller admin hijacked OWNER: got %d, want 5000", cfg.EffectiveOwnerID())
	}

	// 5. Auto-backup never sends to @channel or negative group IDs, only private AdminIDs.
	r := newRig(t, func(c *Config) {
		c.ChatID = "@myalerts,-100999888,424242"
		c.AutoBackupHours = 1
	}, kharej)
	var docChats []string
	var docMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/sendDocument") {
			_ = req.ParseMultipartForm(4 << 20)
			docMu.Lock()
			docChats = append(docChats, req.FormValue("chat_id"))
			docMu.Unlock()
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":1}}`))
	}))
	oldBase := APIBase
	APIBase = srv.URL
	t.Cleanup(func() { APIBase = oldBase; srv.Close() })
	r.n.reload()
	r.n.maybeSendAutoBackup(context.Background())
	docMu.Lock()
	gotChats := append([]string(nil), docChats...)
	docMu.Unlock()
	if len(gotChats) != 1 || gotChats[0] != "424242" {
		t.Fatalf("auto-backup leaked to non-admin targets: %v", gotChats)
	}

	// 6. Group chat never receives #tgToken URL in panelButton.
	_ = os.WriteFile(filepath.Join(r.n.StoreDir, "panel.json"), []byte(`{"base_path":"/panel-g"}`), 0o600)
	_ = os.WriteFile(filepath.Join(r.n.StoreDir, "state.json"), []byte(`{"panel_port":6969,"tunnels":[{"local_ip":"203.0.113.9"}]}`), 0o600)
	r.n.reload()
	grpBtn, _, _ := r.n.panelButton(r.n.cfg, "en", -100999888, 424242)
	if strings.Contains(grpBtn.URL, "#tgToken=") {
		t.Fatalf("group chat panelButton leaked #tgToken: %q", grpBtn.URL)
	}
	dmBtn, _, _ := r.n.panelButton(r.n.cfg, "en", 424242, 424242)
	if !strings.Contains(dmBtn.URL, "#tgToken=424242.") {
		t.Fatalf("private DM panelButton missing #tgToken: %q", dmBtn.URL)
	}

	// 7. Interactive /report is read-only and does not overwrite daily traffic baseline.
	r.n.Traffic = func(string) (uint64, uint64) { return 100, 200 }
	_ = writeJSON(StatePath, state{Traffic: map[string][2]uint64{"kh443": {10, 20}}}, 0o600)
	_ = r.n.reportView()
	if stAfter := r.n.loadState(); stAfter.Traffic["kh443"] != [2]uint64{10, 20} {
		t.Fatalf("/report overwrote daily traffic baseline: %+v", stAfter.Traffic)
	}

	// 8. Bot.Edit returns non-"not modified" 400 errors.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"ok":false,"error_code":400,"description":"Bad Request: can't parse entities"}`))
	}))
	APIBase = errSrv.URL
	if err := NewBot(testToken).Edit(context.Background(), "424242", 1, "<b>bad", nil); err == nil {
		t.Fatal("Bot.Edit swallowed non-not-modified HTTP 400 error")
	}
	errSrv.Close()
	APIBase = srv.URL

	// 9. probeAllHealth under -race when Ping outlives timeout.
	unblock := make(chan struct{})
	defer close(unblock)
	r.n.Ping = func(tc catalog.TunnelConfig) tunnel.PingResult {
		select {
		case <-unblock:
		case <-time.After(3 * time.Second):
		}
		return tunnel.PingResult{OK: true, RTTMs: 12}
	}
	res := r.n.probeAllHealth([]catalog.TunnelConfig{kharej})
	if len(res) != 1 || res[0].stateKey != "down" {
		t.Fatalf("timed out probeAllHealth = %+v, want down", res)
	}
}
