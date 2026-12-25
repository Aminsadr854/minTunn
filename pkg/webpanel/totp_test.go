package webpanel

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTOTPGenerateAndVerify(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil || len(sec) < 16 {
		t.Fatalf("GenerateTOTPSecret: %q %v", sec, err)
	}
	now := time.Unix(1700000000, 0)
	key, err := totpBase32.DecodeString(sec)
	if err != nil {
		t.Fatal(err)
	}
	code := totpCodeAt(key, uint64(now.Unix()/30))
	if !VerifyTOTP(sec, code, now) {
		t.Fatalf("VerifyTOTP rejected current step code %s", code)
	}
	if !VerifyTOTP(sec, code, now.Add(25*time.Second)) {
		t.Fatalf("VerifyTOTP rejected +1 skew code")
	}
	if VerifyTOTP(sec, "000000", now) && code != "000000" {
		t.Fatalf("VerifyTOTP accepted wrong code")
	}
}

func TestAllowedIPsEnforcementAndLoopbackBypass(t *testing.T) {
	if !ipAllowed("", "203.0.113.9") {
		t.Fatal("empty allowlist blocked remote IP")
	}
	if !ipAllowed("198.51.100.0/24, 203.0.113.5", "198.51.100.42") {
		t.Fatal("CIDR match failed")
	}
	if !ipAllowed("198.51.100.0/24, 203.0.113.5", "127.0.0.1") {
		t.Fatal("loopback blocked by allowlist")
	}
	if ipAllowed("198.51.100.0/24, 203.0.113.5", "203.0.113.9") {
		t.Fatal("unlisted IP allowed")
	}

	c, st, _ := setup(t)
	c.login(st.PanelCode)
	basePath := c.server.config().BasePath
	res, out := c.do("POST", "/api/settings", map[string]any{
		"base_path":       basePath,
		"tls_mode":        "http",
		"allowed_ips":     "198.51.100.0/24",
		"session_minutes": 120,
	})
	if res.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("save allowlist settings: %d %v", res.StatusCode, out)
	}

	// Request from unlisted external IP gets 404 stealth response.
	req := httptest.NewRequest("GET", "http://panel.test"+basePath+"/", nil)
	req.RemoteAddr = "203.0.113.99:54321"
	w := httptest.NewRecorder()
	c.server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unlisted IP got %d, want 404", w.Code)
	}

	// Request from allowed subnet gets 200 OK.
	req2 := httptest.NewRequest("GET", "http://panel.test"+basePath+"/", nil)
	req2.RemoteAddr = "198.51.100.15:54321"
	w2 := httptest.NewRecorder()
	c.server.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("allowed IP got %d, want 200", w2.Code)
	}
}

func TestTOTPLoginEnforcement(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	basePath := c.server.config().BasePath

	res, setupOut := c.do("GET", "/api/settings?totp_setup=1", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("totp_setup: %d %v", res.StatusCode, setupOut)
	}
	sec, _ := setupOut["secret"].(string)
	if sec == "" || !strings.HasPrefix(setupOut["otpauth_uri"].(string), "otpauth://totp/") {
		t.Fatalf("invalid totp_setup payload: %v", setupOut)
	}

	key, _ := totpBase32.DecodeString(sec)
	validCode := totpCodeAt(key, uint64(time.Now().Unix()/30))

	// Enabling 2FA without a valid verification code fails.
	res, _ = c.do("POST", "/api/settings", map[string]any{
		"base_path":    basePath,
		"tls_mode":     "http",
		"totp_enabled": true,
		"totp_secret":  sec,
		"totp_code":    "000000",
	})
	if res.StatusCode != http.StatusBadRequest && validCode != "000000" {
		t.Fatalf("expected 400 with wrong totp_code, got %d", res.StatusCode)
	}

	// Enabling 2FA with valid code succeeds and masks secret in response.
	res, saved := c.do("POST", "/api/settings", map[string]any{
		"base_path":    basePath,
		"tls_mode":     "http",
		"totp_enabled": true,
		"totp_secret":  sec,
		"totp_code":    validCode,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enable TOTP failed: %d %v", res.StatusCode, saved)
	}
	cfgMap := saved["config"].(map[string]any)
	if cfgMap["totp_enabled"] != true || cfgMap["totp_secret"] != nil {
		t.Fatalf("secret leaked or totp_enabled false: %v", cfgMap)
	}

	// Login without TOTP fails when TOTP is enabled.
	res, loginOut := c.do("POST", "/api/login", map[string]string{"code": st.PanelCode})
	if res.StatusCode != http.StatusUnauthorized || loginOut["totp_required"] != true {
		t.Fatalf("login without totp: %d %v", res.StatusCode, loginOut)
	}

	// Login with valid TOTP succeeds.
	res, loginOut = c.do("POST", "/api/login", map[string]string{"code": st.PanelCode, "totp": validCode})
	if res.StatusCode != http.StatusOK || loginOut["ok"] != true {
		t.Fatalf("login with valid totp: %d %v", res.StatusCode, loginOut)
	}
	c.cookie = res.Cookies()[0]
	_, ov := c.do("GET", "/api/overview", nil)
	c.csrf, _ = ov["csrf_token"].(string)

	// Replaying the same TOTP code in the same time step must be rejected (RFC 6238 §5.2).
	res, _ = c.do("POST", "/api/login", map[string]string{"code": st.PanelCode, "totp": validCode})
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code accepted: %d", res.StatusCode)
	}

	// Disabling 2FA without current_totp or login_code must be rejected.
	res, _ = c.do("POST", "/api/settings", map[string]any{
		"base_path":    basePath,
		"tls_mode":     "http",
		"totp_enabled": false,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("unconfirmed 2FA disable accepted: %d", res.StatusCode)
	}

	// Disabling 2FA with valid login_code succeeds.
	res, saved = c.do("POST", "/api/settings", map[string]any{
		"base_path":    basePath,
		"tls_mode":     "http",
		"totp_enabled": false,
		"login_code":   st.PanelCode,
	})
	if res.StatusCode != http.StatusOK || saved["ok"] != true {
		t.Fatalf("confirmed 2FA disable failed: %d %v", res.StatusCode, saved)
	}
}

func TestTOTPSecretValidationAndPendingSecretBinding(t *testing.T) {
	if err := validatePanelConfig(PanelConfig{BasePath: "/panel-valid1", TOTPEnabled: true, TOTPSecret: "SHORT"}); err == nil {
		t.Fatal("short TOTP secret accepted")
	}
	if err := validatePanelConfig(PanelConfig{BasePath: "/panel-valid1", TOTPEnabled: true, TOTPSecret: "!!!NOTBASE32!!!"}); err == nil {
		t.Fatal("invalid base32 TOTP secret accepted")
	}

	c, st, _ := setup(t)
	c.login(st.PanelCode)
	basePath := c.server.config().BasePath
	// Trying to enable an arbitrary client-chosen secret without server setup fails.
	rogueSec, _ := GenerateTOTPSecret()
	key, _ := totpBase32.DecodeString(rogueSec)
	code := totpCodeAt(key, uint64(time.Now().Unix()/30))
	res, _ := c.do("POST", "/api/settings", map[string]any{
		"base_path":    basePath,
		"tls_mode":     "http",
		"totp_enabled": true,
		"totp_secret":  rogueSec,
		"totp_code":    code,
	})
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("client-injected TOTP secret accepted: %d", res.StatusCode)
	}
}

func TestPasswordOracleRateLimitedAndGlobalBackoff(t *testing.T) {
	c, st, _ := setup(t)
	c.login(st.PanelCode)
	basePath := c.server.config().BasePath
	_, setupOut := c.do("GET", "/api/settings?totp_setup=1", nil)
	sec := setupOut["secret"].(string)
	key, _ := totpBase32.DecodeString(sec)
	validCode := totpCodeAt(key, uint64(time.Now().Unix()/30))
	res, _ := c.do("POST", "/api/settings", map[string]any{
		"base_path": basePath, "tls_mode": "http", "totp_enabled": true, "totp_secret": sec, "totp_code": validCode,
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("enable TOTP: %d", res.StatusCode)
	}
	// Repeating empty-TOTP requests with correct password must still hit rate limit!
	for i := 0; i < loginFailures; i++ {
		res, _ = c.do("POST", "/api/login", map[string]string{"code": st.PanelCode})
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, res.StatusCode)
		}
	}
	res, _ = c.do("POST", "/api/login", map[string]string{"code": st.PanelCode})
	if res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("password oracle not rate-limited: got %d, want 429", res.StatusCode)
	}

	// Global backoff across distinct IPs.
	l := loginLimiter{fails: map[string]*failure{}}
	for i := 0; i < globalLoginFailures; i++ {
		l.fail("198.51.100." + string(rune('0'+i%10)) + string(rune('a'+i/10)))
	}
	if l.blocked("203.0.113.99") <= 0 {
		t.Fatal("global login lockout did not engage across distinct IPs")
	}
}

func TestAllowedIPsFailsClosedAndTrustedProxies(t *testing.T) {
	// Malformed allowlist must fail closed.
	if ipAllowed("not-an-ip", "203.0.113.5") {
		t.Fatal("malformed allowlist failed open")
	}
	// Proxied loopback must NOT bypass AllowedIPs.
	if ipAllowedWithProxy("198.51.100.0/24", "127.0.0.1", true) {
		t.Fatal("proxied request bypassed AllowedIPs via loopback exemption")
	}

	c, st, _ := setup(t)
	c.login(st.PanelCode)
	basePath := c.server.config().BasePath
	res, out := c.do("POST", "/api/settings", map[string]any{
		"base_path":       basePath,
		"tls_mode":        "http",
		"allowed_ips":     "198.51.100.0/24",
		"trusted_proxies": []string{"127.0.0.1"},
	})
	if res.StatusCode != http.StatusOK {
		t.Fatalf("save trusted_proxies: %d %v", res.StatusCode, out)
	}

	// External client behind loopback reverse proxy gets blocked by AllowedIPs (NOT exempted as loopback!).
	req := httptest.NewRequest("GET", "http://panel.test"+basePath+"/", nil)
	req.RemoteAddr = "127.0.0.1:44444"
	req.Header.Set("X-Forwarded-For", "127.0.0.1, 203.0.113.77")
	req.Header.Set("X-Forwarded-Proto", "https")
	w := httptest.NewRecorder()
	c.server.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("proxied unlisted client got %d, want 404", w.Code)
	}

	// Allowed client behind trusted proxy succeeds and honors X-Forwarded-Proto=https (HSTS).
	req2 := httptest.NewRequest("GET", "http://panel.test"+basePath+"/", nil)
	req2.RemoteAddr = "127.0.0.1:44444"
	req2.Header.Set("X-Forwarded-For", "198.51.100.42")
	req2.Header.Set("X-Forwarded-Proto", "https")
	w2 := httptest.NewRecorder()
	c.server.Handler().ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || w2.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("proxied allowed client: code=%d hsts=%q", w2.Code, w2.Header().Get("Strict-Transport-Security"))
	}

	// Untrusted proxy cannot spoof X-Forwarded-For or X-Forwarded-Proto.
	req3 := httptest.NewRequest("GET", "http://panel.test"+basePath+"/", nil)
	req3.RemoteAddr = "203.0.113.50:44444"
	req3.Header.Set("X-Forwarded-For", "198.51.100.42")
	req3.Header.Set("X-Forwarded-Proto", "https")
	w3 := httptest.NewRecorder()
	c.server.Handler().ServeHTTP(w3, req3)
	if w3.Code != http.StatusNotFound {
		t.Fatalf("untrusted proxy spoofed AllowedIPs: %d", w3.Code)
	}
}
