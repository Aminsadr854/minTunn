package notify

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultInitDataMaxAge bounds how old Telegram WebApp initData may be.
	DefaultInitDataMaxAge = 10 * time.Minute
	// DefaultPanelTokenTTL is the lifetime of a signed HTTP direct-login link
	// placed on the bot's private-DM "Open Web Panel" button.
	DefaultPanelTokenTTL = 5 * time.Minute
	maxPanelTokenTTL     = 30 * time.Minute
	panelTokenNonceBytes = 16
	maxInitDataLen       = 8192
	maxFutureSkewSec     = 120
)

var (
	ErrInvalidInitData = errors.New("invalid telegram initData")
	ErrExpiredInitData = errors.New("expired telegram initData")
	ErrNotAdmin        = errors.New("telegram user is not a configured admin")
)

// WebAppUser represents the authenticated Telegram user extracted from signed initData.
type WebAppUser struct {
	ID        int64  `json:"id"`
	Username  string `json:"username,omitempty"`
	FirstName string `json:"first_name,omitempty"`
	LastName  string `json:"last_name,omitempty"`
}

// VerifyInitData cryptographically verifies Telegram Mini App initData using
// HMAC-SHA256 with secret_key = HMAC-SHA256("WebAppData", botToken), checks
// auth_date freshness against now/maxAge, and confirms user.id belongs to admins.
func VerifyInitData(initData, botToken string, admins []int64, now time.Time, maxAge time.Duration) (WebAppUser, error) {
	if botToken == "" || len(admins) == 0 {
		return WebAppUser{}, ErrNotAdmin
	}
	if len(initData) == 0 || len(initData) > maxInitDataLen {
		return WebAppUser{}, ErrInvalidInitData
	}
	vals, err := url.ParseQuery(initData)
	if err != nil {
		return WebAppUser{}, ErrInvalidInitData
	}
	for _, vs := range vals {
		if len(vs) != 1 {
			return WebAppUser{}, ErrInvalidInitData
		}
	}
	gotHash := strings.ToLower(strings.TrimSpace(vals.Get("hash")))
	if len(gotHash) != 64 {
		return WebAppUser{}, ErrInvalidInitData
	}
	if _, err := hex.DecodeString(gotHash); err != nil {
		return WebAppUser{}, ErrInvalidInitData
	}

	authDateStr := strings.TrimSpace(vals.Get("auth_date"))
	authDate, err := strconv.ParseInt(authDateStr, 10, 64)
	if err != nil || authDate <= 0 {
		return WebAppUser{}, ErrInvalidInitData
	}
	if maxAge <= 0 {
		maxAge = DefaultInitDataMaxAge
	}
	age := now.Unix() - authDate
	if age > int64(maxAge.Seconds()) || age < -maxFutureSkewSec {
		return WebAppUser{}, ErrExpiredInitData
	}

	// Build Telegram data_check_string: sorted "key=value" lines excluding "hash".
	keys := make([]string, 0, len(vals))
	for k := range vals {
		if k == "hash" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+"="+vals.Get(k))
	}
	dataCheck := strings.Join(lines, "\n")

	secretMAC := hmac.New(sha256.New, []byte("WebAppData"))
	secretMAC.Write([]byte(botToken))
	secretKey := secretMAC.Sum(nil)

	calcMAC := hmac.New(sha256.New, secretKey)
	calcMAC.Write([]byte(dataCheck))
	expectedHash := hex.EncodeToString(calcMAC.Sum(nil))

	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(expectedHash)) != 1 {
		return WebAppUser{}, ErrInvalidInitData
	}

	userJSON := strings.TrimSpace(vals.Get("user"))
	if userJSON == "" {
		return WebAppUser{}, ErrInvalidInitData
	}
	var user WebAppUser
	if err := json.Unmarshal([]byte(userJSON), &user); err != nil || user.ID <= 0 {
		return WebAppUser{}, ErrInvalidInitData
	}

	for _, id := range admins {
		if id == user.ID {
			return user, nil
		}
	}
	return WebAppUser{}, ErrNotAdmin
}

func panelLoginKey(botToken string) []byte {
	m := hmac.New(sha256.New, []byte("MinTunnPanelLogin"))
	m.Write([]byte(botToken))
	return m.Sum(nil)
}

func panelLoginMAC(botToken, authGen, payload string) string {
	mac := hmac.New(sha256.New, panelLoginKey(botToken))
	if authGen != "" {
		mac.Write([]byte("gen:"))
		mac.Write([]byte(authGen))
		mac.Write([]byte("|"))
	}
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignPanelLoginToken mints a short-lived HMAC-SHA256 admin login token with a
// random 128-bit nonce (jti) for a bot-generated private-DM Web Panel URL
// (used on plain HTTP panels where Telegram does not allow in-app web_app
// iframes). Format: "<uid>.<exp>.<32-hex-jti>.<64-hex-mac>".
func SignPanelLoginToken(botToken string, userID int64, now time.Time, ttl time.Duration) string {
	return SignPanelLoginTokenWithGen(botToken, userID, "", now, ttl)
}

// SignPanelLoginTokenWithGen mints a short-lived HMAC-SHA256 admin login token
// bound to an optional authGen (e.g., panel logout/rotation generation) and a
// random 128-bit nonce (jti).
func SignPanelLoginTokenWithGen(botToken string, userID int64, authGen string, now time.Time, ttl time.Duration) string {
	if botToken == "" || userID <= 0 {
		return ""
	}
	if ttl <= 0 || ttl > maxPanelTokenTTL {
		ttl = DefaultPanelTokenTTL
	}
	var nonce [panelTokenNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ""
	}
	exp := now.Add(ttl).Unix()
	payload := strconv.FormatInt(userID, 10) + "." + strconv.FormatInt(exp, 10) + "." + hex.EncodeToString(nonce[:])
	return payload + "." + panelLoginMAC(botToken, authGen, payload)
}

// VerifyPanelLoginToken validates a signed bot login token, checking HMAC
// authenticity, expiry/future bounds, nonce syntax, and live membership in admins.
func VerifyPanelLoginToken(token, botToken string, admins []int64, now time.Time) (int64, error) {
	uid, _, err := VerifyPanelLoginTokenWithGen(token, botToken, "", admins, now)
	return uid, err
}

// VerifyPanelLoginTokenWithNonce validates a signed bot login token and returns
// both the authenticated admin user ID and the unique 128-bit hex nonce (jti)
// so callers can enforce strict single-use consumption.
func VerifyPanelLoginTokenWithNonce(token, botToken string, admins []int64, now time.Time) (int64, string, error) {
	return VerifyPanelLoginTokenWithGen(token, botToken, "", admins, now)
}

// VerifyPanelLoginTokenWithGen validates a signed bot login token bound to
// authGen and returns both the authenticated admin user ID and its unique
// 128-bit hex nonce (jti).
func VerifyPanelLoginTokenWithGen(token, botToken, authGen string, admins []int64, now time.Time) (int64, string, error) {
	if botToken == "" || len(admins) == 0 {
		return 0, "", ErrNotAdmin
	}
	token = strings.TrimSpace(token)
	if len(token) == 0 || len(token) > 220 {
		return 0, "", ErrInvalidInitData
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 {
		return 0, "", ErrInvalidInitData
	}
	uid, err1 := strconv.ParseInt(parts[0], 10, 64)
	exp, err2 := strconv.ParseInt(parts[1], 10, 64)
	jti := strings.ToLower(parts[2])
	sig := strings.ToLower(parts[3])
	if err1 != nil || err2 != nil || uid <= 0 || exp <= 0 || len(jti) != panelTokenNonceBytes*2 || len(sig) != 64 {
		return 0, "", ErrInvalidInitData
	}
	if _, err := hex.DecodeString(jti); err != nil {
		return 0, "", ErrInvalidInitData
	}
	if _, err := hex.DecodeString(sig); err != nil {
		return 0, "", ErrInvalidInitData
	}
	nowSec := now.Unix()
	if nowSec > exp || exp > nowSec+int64(maxPanelTokenTTL.Seconds())+maxFutureSkewSec {
		return 0, "", ErrExpiredInitData
	}
	payload := parts[0] + "." + parts[1] + "." + parts[2]
	expected := panelLoginMAC(botToken, authGen, payload)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) != 1 {
		return 0, "", ErrInvalidInitData
	}
	for _, id := range admins {
		if id == uid {
			return uid, jti, nil
		}
	}
	return 0, "", ErrNotAdmin
}
