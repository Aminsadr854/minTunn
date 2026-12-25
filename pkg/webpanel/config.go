package webpanel

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"time"

	"mintunn/pkg/atomicfile"
)

// PanelConfig contains no certificate contents or private key material.
type PanelConfig struct {
	BasePath       string   `json:"base_path"`
	Domain         string   `json:"domain"`
	CertFile       string   `json:"cert_file"`
	KeyFile        string   `json:"key_file"`
	TOTPEnabled    bool     `json:"totp_enabled,omitempty"`
	TOTPSecret     string   `json:"totp_secret,omitempty"`
	AllowedIPs     string   `json:"allowed_ips,omitempty"`
	TrustedProxies []string `json:"trusted_proxies,omitempty"`
	SessionMinutes int      `json:"session_minutes,omitempty"`
}

func (c PanelConfig) SafeView() PanelConfig {
	c.TOTPSecret = ""
	if c.TrustedProxies != nil {
		c.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	}
	return c
}

func (c PanelConfig) sessionDuration() time.Duration {
	if c.SessionMinutes >= 5 && c.SessionMinutes <= 43200 {
		return time.Duration(c.SessionMinutes) * time.Minute
	}
	return 7 * 24 * time.Hour
}

var panelPathRE = regexp.MustCompile(`^/[A-Za-z0-9][A-Za-z0-9_-]{5,63}$`)
var domainLabelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func randomID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func atomicJSON(path string, value any) error {
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".panel-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return atomicfile.Replace(f.Name(), path)
}

// LoadConfig initializes a persistent, unpredictable path once. Existing invalid
// configurations fail closed rather than silently exposing the root URL.
func LoadConfig(dir string) (PanelConfig, error) {
	var c PanelConfig
	if err := os.MkdirAll(dir, 0700); err != nil {
		return c, err
	}
	path := filepath.Join(dir, "panel.json")
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		id, e := randomID()
		if e != nil {
			return c, e
		}
		c.BasePath = "/panel-" + id
		b, e = json.MarshalIndent(c, "", "  ")
		if e != nil {
			return c, e
		}
		// Link a fully written temporary file atomically; concurrent readers never
		// observe an empty configuration during first setup.
		f, e := os.CreateTemp(dir, ".panel-init-*.tmp")
		if e != nil {
			return c, e
		}
		defer os.Remove(f.Name())
		if _, e = f.Write(b); e != nil {
			f.Close()
			return c, e
		}
		if e = f.Sync(); e != nil {
			f.Close()
			return c, e
		}
		if e = f.Close(); e != nil {
			return c, e
		}
		if e = os.Link(f.Name(), path); os.IsExist(e) {
			return LoadConfig(dir)
		} else if e != nil {
			return c, e
		}

		return c, nil
	}
	if err != nil {
		return c, err
	}
	if len(b) > 8192 {
		return c, errors.New("panel configuration is too large")
	}
	if err = json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("invalid panel.json: %w", err)
	}
	if err = validatePanelConfig(c); err != nil {
		return c, err
	}
	return c, nil
}

func validatePanelConfig(c PanelConfig) error {
	if !panelPathRE.MatchString(c.BasePath) {
		return errors.New("panel path must start with / and contain 6–64 letters, digits, underscores or hyphens")
	}
	if c.Domain != "" {
		if len(c.Domain) > 253 || c.Domain != strings.ToLower(c.Domain) {
			return errors.New("invalid domain")
		}
		for _, label := range strings.Split(c.Domain, ".") {
			if !domainLabelRE.MatchString(label) {
				return errors.New("enter a hostname without scheme, port or path")
			}
		}
	}
	if (c.CertFile == "") != (c.KeyFile == "") {
		return errors.New("both certificate and private key are required")
	}
	if c.AllowedIPs != "" {
		if _, _, err := parseAllowedIPs(c.AllowedIPs); err != nil {
			return err
		}
	}
	if len(c.TrustedProxies) > 0 {
		if _, _, err := parseTrustedProxies(c.TrustedProxies); err != nil {
			return err
		}
	}
	if c.SessionMinutes != 0 && (c.SessionMinutes < 5 || c.SessionMinutes > 43200) {
		return errors.New("session timeout must be between 5 and 43200 minutes")
	}
	if c.TOTPEnabled {
		if _, err := validateTOTPSecret(c.TOTPSecret); err != nil {
			return err
		}
	} else if strings.TrimSpace(c.TOTPSecret) != "" {
		if _, err := validateTOTPSecret(c.TOTPSecret); err != nil {
			return err
		}
	}
	if c.CertFile != "" {
		if !filepath.IsAbs(c.CertFile) || !filepath.IsAbs(c.KeyFile) {
			return errors.New("certificate paths must be absolute")
		}
		_, err := loadPanelCertificate(c)
		return err
	}
	return nil
}

func readPEM(path string) ([]byte, error) {
	const maxPEMSize = 64 << 10
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPEMSize {
		return nil, errors.New("certificate files must be regular files smaller than 64 KiB")
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxPEMSize {
		return nil, errors.New("certificate files must be regular files smaller than 64 KiB")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPEMSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxPEMSize {
		return nil, errors.New("certificate files must be regular files smaller than 64 KiB")
	}
	return b, nil
}

func loadPanelCertificate(c PanelConfig) (tls.Certificate, error) {
	certPEM, err := readPEM(c.CertFile)
	if err != nil {
		log.Printf("panel certificate read failed (%s): %v", c.CertFile, err)
		return tls.Certificate{}, errors.New("unable to load certificate file")
	}
	keyPEM, err := readPEM(c.KeyFile)
	if err != nil {
		log.Printf("panel private key read failed (%s): %v", c.KeyFile, err)
		return tls.Certificate{}, errors.New("unable to load private key file")
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Printf("panel key pair validation failed: %v", err)
		return pair, errors.New("certificate and private key are invalid or do not match")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		log.Printf("panel certificate parse failed: %v", err)
		return pair, errors.New("certificate is invalid")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return pair, errors.New("certificate is expired or not yet valid")
	}
	if c.Domain != "" {
		if err = leaf.VerifyHostname(c.Domain); err != nil {
			return pair, errors.New("certificate does not cover the configured domain")
		}
	}
	if len(leaf.ExtKeyUsage) > 0 {
		allowed := false
		for _, u := range leaf.ExtKeyUsage {
			allowed = allowed || u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny
		}
		if !allowed {
			return pair, errors.New("certificate is not valid for a TLS server")
		}
	}
	pair.Leaf = leaf
	return pair, nil
}

func formatConfigHostPort(host, port, scheme string) string {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	port = strings.TrimSpace(port)
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	if port == "" || port == defaultPort {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func configURLWithScheme(c PanelConfig, host, port string, https bool) string {
	if c.Domain != "" {
		host = c.Domain
	}
	scheme := "http"
	if https || c.CertFile != "" {
		scheme = "https"
	}
	return scheme + "://" + formatConfigHostPort(host, port, scheme) + c.BasePath + "/"
}

func configURL(c PanelConfig, host, port string) string {
	return configURLWithScheme(c, host, port, c.CertFile != "")
}

func PanelURL(dir, host string, port int) (string, error) {
	c, err := LoadConfig(dir)
	if err != nil {
		return "", err
	}
	return configURL(c, host, fmt.Sprint(port)), nil
}

func pruneStaleCertDirs(storeDir, keepCertFile, keepKeyFile string) {
	if storeDir == "" {
		return
	}
	certDir := filepath.Join(storeDir, "certificates")
	entries, err := os.ReadDir(certDir)
	if err != nil {
		return
	}
	keepCertDir := ""
	if keepCertFile != "" {
		keepCertDir = filepath.Clean(filepath.Dir(keepCertFile))
	}
	keepKeyDir := ""
	if keepKeyFile != "" {
		keepKeyDir = filepath.Clean(filepath.Dir(keepKeyFile))
	}
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "pair-") {
			continue
		}
		full := filepath.Clean(filepath.Join(certDir, entry.Name()))
		if full == keepCertDir || full == keepKeyDir {
			continue
		}
		_ = os.RemoveAll(full)
	}
}

func (s *Server) config() PanelConfig {
	s.configMu.RLock()
	defer s.configMu.RUnlock()
	c := s.panelConfig
	if c.TrustedProxies != nil {
		c.TrustedProxies = append([]string(nil), c.TrustedProxies...)
	}
	return c
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		c := s.config()
		if r.URL.Query().Get("totp_setup") == "1" {
			sec, err := GenerateTOTPSecret()
			if err != nil {
				writeError(w, 500, err)
				return
			}
			s.totpMu.Lock()
			s.pendingTOTP = sec
			s.pendingTOTPExp = time.Now().Add(15 * time.Minute)
			s.totpMu.Unlock()
			writeJSON(w, 200, map[string]any{
				"secret":      sec,
				"otpauth_uri": OTPAuthURI(sec, "admin"),
			})
			return
		}
		writeJSON(w, 200, c.SafeView())
		return
	}
	var req struct {
		PanelConfig
		TrustedProxies *[]string `json:"trusted_proxies"`
		TLSMode        string    `json:"tls_mode"`
		CertPEM        string    `json:"cert_pem"`
		KeyPEM         string    `json:"key_pem"`
		TOTPCode       string    `json:"totp_code"`
		CurrentTOTP    string    `json:"current_totp"`
		LoginCode      string    `json:"login_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, 400, err)
		return
	}
	req.Domain = strings.ToLower(strings.TrimSpace(req.Domain))
	st, storeErr := s.store()
	s.configMu.Lock()
	locked := true
	defer func() {
		if locked {
			s.configMu.Unlock()
		}
	}()
	previous := s.panelConfig
	c := req.PanelConfig
	if req.TrustedProxies == nil {
		c.TrustedProxies = append([]string(nil), previous.TrustedProxies...)
	} else {
		_, normProxies, err := parseTrustedProxies(*req.TrustedProxies)
		if err != nil {
			writeError(w, 400, err)
			return
		}
		c.TrustedProxies = normProxies
	}
	if c.AllowedIPs != "" {
		_, norm, err := parseAllowedIPs(c.AllowedIPs)
		if err != nil {
			writeError(w, 400, err)
			return
		}
		c.AllowedIPs = norm
	}

	now := time.Now()
	confirmCurrent2FA := func() error {
		curTOTP := strings.TrimSpace(req.CurrentTOTP)
		loginCode := strings.TrimSpace(req.LoginCode)
		if curTOTP == "" && loginCode == "" {
			return errors.New("enter your current 6-digit 2FA code or panel login code to disable or rotate 2FA")
		}
		if curTOTP != "" && s.verifyAndConsumeTOTP(previous.TOTPSecret, curTOTP, now) {
			return nil
		}
		if loginCode != "" && storeErr == nil && subtle.ConstantTimeCompare([]byte(loginCode), []byte(st.PanelCode)) == 1 {
			return nil
		}
		return errors.New("invalid current 2FA code or panel login code")
	}

	totpChanged := false
	if c.TOTPEnabled {
		rawSecret := strings.TrimSpace(c.TOTPSecret)
		keepingExisting := previous.TOTPEnabled && (rawSecret == "" && strings.TrimSpace(req.TOTPCode) == "" || rawSecret == previous.TOTPSecret)
		if keepingExisting {
			c.TOTPSecret = previous.TOTPSecret
		} else {
			if previous.TOTPEnabled {
				if err := confirmCurrent2FA(); err != nil {
					writeError(w, 400, err)
					return
				}
			}
			s.totpMu.Lock()
			pending, pendingExp := s.pendingTOTP, s.pendingTOTPExp
			s.totpMu.Unlock()
			if pending == "" || now.After(pendingExp) {
				writeError(w, 400, errors.New("generate a new 2FA secret first"))
				return
			}
			if rawSecret == "" {
				c.TOTPSecret = pending
			} else {
				normSec, err := validateTOTPSecret(rawSecret)
				if err != nil {
					writeError(w, 400, err)
					return
				}
				if subtle.ConstantTimeCompare([]byte(normSec), []byte(pending)) != 1 {
					writeError(w, 400, errors.New("2FA secret does not match the server-generated setup secret"))
					return
				}
				c.TOTPSecret = normSec
			}
			if !VerifyTOTP(c.TOTPSecret, req.TOTPCode, now) {
				writeError(w, 400, errors.New("enter a valid 6-digit authenticator code to enable 2FA"))
				return
			}
			totpChanged = true
		}
	} else {
		if previous.TOTPEnabled {
			if err := confirmCurrent2FA(); err != nil {
				writeError(w, 400, err)
				return
			}
			totpChanged = true
		}
		c.TOTPSecret = ""
	}

	var staging string
	if req.TLSMode == "http" {
		c.CertFile, c.KeyFile = "", ""
	} else if req.TLSMode != "https" {
		writeError(w, 400, errors.New("choose http or https"))
		return
	}
	reqClientIP, reqProxied := requestClientInfo(r, previous.TrustedProxies)
	reqHTTPS := isHTTPSWithTrusted(r, previous.TrustedProxies)
	if req.TLSMode == "https" && (req.CertPEM != "" || req.KeyPEM != "") {
		ip := net.ParseIP(reqClientIP)
		directLoopback := !reqProxied && r.TLS == nil && ip != nil && ip.IsLoopback()
		if !reqHTTPS && !directLoopback {
			writeError(w, 400, errors.New("private-key uploads require HTTPS or a direct loopback connection; use server certificate paths over HTTP"))
			return
		}
		if req.CertPEM == "" || req.KeyPEM == "" {
			writeError(w, 400, errors.New("upload both fullchain.pem and privkey.pem"))
			return
		}
		certDir := filepath.Join(s.storeDir, "certificates")
		if err := os.MkdirAll(certDir, 0700); err != nil {
			writeError(w, 500, err)
			return
		}
		var err error
		staging, err = os.MkdirTemp(certDir, "pair-")
		if err != nil {
			writeError(w, 500, err)
			return
		}
		keep := false
		defer func() {
			if !keep {
				os.RemoveAll(staging)
			}
		}()
		c.CertFile, c.KeyFile = filepath.Join(staging, "fullchain.pem"), filepath.Join(staging, "privkey.pem")
		if err = os.WriteFile(c.CertFile, []byte(req.CertPEM), 0600); err != nil {
			writeError(w, 500, err)
			return
		}
		if err = os.WriteFile(c.KeyFile, []byte(req.KeyPEM), 0600); err != nil {
			writeError(w, 500, err)
			return
		}
		if err = validatePanelConfig(c); err != nil {
			writeError(w, 400, err)
			return
		}
		if err = atomicJSON(filepath.Join(s.storeDir, "panel.json"), c); err != nil {
			writeError(w, 500, err)
			return
		}
		keep = true
	} else {
		if req.TLSMode == "https" && c.CertFile == "" {
			writeError(w, 400, errors.New("HTTPS requires a valid certificate and private key"))
			return
		}
		if err := validatePanelConfig(c); err != nil {
			writeError(w, 400, err)
			return
		}
		if err := atomicJSON(filepath.Join(s.storeDir, "panel.json"), c); err != nil {
			writeError(w, 500, err)
			return
		}
	}
	pruneStaleCertDirs(s.storeDir, c.CertFile, c.KeyFile)
	if totpChanged {
		s.totpMu.Lock()
		s.pendingTOTP = ""
		s.pendingTOTPExp = time.Time{}
		s.lastTOTPStep = 0
		s.totpMu.Unlock()
	}
	changed := !reflect.DeepEqual(c, previous)
	s.panelConfig = c
	newCfg := c.SafeView()
	s.configMu.Unlock()
	locked = false

	s.invalidateTelegramMiniAppCache()
	if changed {
		s.authGeneration.Add(1)
		s.minTgAuthUnix.Store(time.Now().Unix())
		s.stopAllTests()
		s.clearSessionCookieWithHTTPS(w, r, previous.BasePath, reqHTTPS)
	}
	httpsRedirect := c.CertFile != "" || isHTTPSWithTrusted(r, c.TrustedProxies) || reqHTTPS
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = strings.Trim(strings.TrimSpace(r.Host), "[]")
		if reqProxied || isTrustedProxy(remoteAddrIP(r), c.TrustedProxies) {
			port = ""
		} else {
			_, port, _ = net.SplitHostPort(s.listenAddr)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "url": configURLWithScheme(c, host, port, httpsRedirect), "config": newCfg})
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	select {
	case s.reload <- struct{}{}:
	default:
	}
}
