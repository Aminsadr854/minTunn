package webpanel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mintunn/pkg/catalog"
	"mintunn/pkg/hostip"
	"mintunn/pkg/tunnel"
)

const (
	mtuProbeWindow = 30 * time.Second
	mtuProbeBurst  = 6
)

func publicIPv4() string                      { return hostip.Public4() }
func localIPv4() string                       { return hostip.Local4() }
func localIPv4List() []string                 { return hostip.Local4List() }
func usableForTunnels(ifc net.Interface) bool { return hostip.UsableForTunnels(ifc) }

// defaultLocalIP picks this server's address when left blank in the create/deploy
// form. L4 and Reverse/Carrier tunnels bind wildcard :port and only use LocalIP
// to advertise this server in the mintunn:// setup link, so on a 1:1 NAT VPS
// (RFC1918 interface address) the public IPv4 is preferred so the peer dials a
// reachable address.
func defaultLocalIP(tc catalog.TunnelConfig) string {
	loc := localIPv4()
	if m, ok := catalog.LookupMethod(tc.Method); ok && (m.L4() || tc.Reverse || tc.Carrier || m.StreamStealth()) {
		if ip := net.ParseIP(loc); ip == nil || ip.IsPrivate() {
			if pub := publicIPv4(); pub != "" {
				return pub
			}
		}
	}
	return loc
}

// handleHostIPs offers both addresses so the user picks the one the tunnel
// should use: the public IPv4 and the addresses configured on this server.
func (s *Server) handleHostIPs(w http.ResponseWriter, r *http.Request) {
	body, _ := json.Marshal(map[string]any{"public": hostip.Public4(), "local": hostip.Local4List()})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *Server) allowMTUProbe(now time.Time) bool {
	s.mtuProbeMu.Lock()
	defer s.mtuProbeMu.Unlock()
	cutoff := now.Add(-mtuProbeWindow)
	kept := s.mtuProbeTimes[:0]
	for _, ts := range s.mtuProbeTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= mtuProbeBurst {
		s.mtuProbeTimes = kept
		return false
	}
	s.mtuProbeTimes = append(kept, now)
	return true
}

func (s *Server) respondMTU(w http.ResponseWriter, r *http.Request, method, localIP, remoteIP, fecModeRaw string, port, padding, lanes int, reverse, carrier, activeProbe bool) {
	m, ok := catalog.LookupMethod(strings.TrimSpace(method))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown method"})
		return
	}
	if m.L4() {
		writeJSON(w, http.StatusOK, map[string]any{"l4": true, "path_mtu": 0, "tunnel_mtu": 0, "source": "none"})
		return
	}
	fecMode, valid := catalog.NormalizeFECMode(fecModeRaw)
	tc := catalog.TunnelConfig{
		Method: m.Name, FECMode: fecMode, Port: port, Padding: padding,
		Lanes: lanes, Reverse: reverse, Carrier: carrier,
	}
	if !valid || (fecMode == catalog.FECAdaptive && !tc.SupportsAdaptiveFEC()) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported FEC mode"})
		return
	}

	pathMTU := 1500
	source := "default"
	if activeProbe {
		if remoteIP != "" && !isPublicUnicastIP(net.ParseIP(remoteIP)) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "remote_ip must be a public unicast IP address"})
			return
		}
		if !s.allowMTUProbe(time.Now()) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many MTU probe requests; try again shortly"})
			return
		}
		slot := s.mtuProbeSlot
		if slot != nil {
			select {
			case slot <- struct{}{}:
				defer func() { <-slot }()
			default:
				writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many MTU probes running; retry shortly"})
				return
			}
		}
		if remoteIP != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 2500*time.Millisecond)
			pathMTU, source = tunnel.ProbePathMTU(ctx, localIP, remoteIP)
			cancel()
		} else if u, detected := tunnel.DetectUnderlayMTU(localIP, remoteIP); detected {
			pathMTU, source = u, "interface"
		}
	} else if u, detected := tunnel.DetectUnderlayMTU(localIP, remoteIP); detected {
		pathMTU, source = u, "interface"
	}
	rec := tunnel.DefaultMTUForConfig(tc, m, pathMTU)
	writeJSON(w, http.StatusOK, map[string]any{
		"l4":         false,
		"path_mtu":   pathMTU,
		"source":     source,
		"tunnel_mtu": rec,
		"floor":      tunnel.MinMTU(m),
	})
}

// handleMTU computes the recommended tunnel MTU passively from local interface
// metadata. Active ICMP probing requires POST /api/mtu/probe (CSRF-protected).
func (s *Server) handleMTU(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	port, _ := strconv.Atoi(q.Get("port"))
	padding, _ := strconv.Atoi(q.Get("padding"))
	lanes, _ := strconv.Atoi(q.Get("lanes"))
	reverse := q.Get("reverse") == "1" || q.Get("reverse") == "true"
	carrier := q.Get("carrier") == "1" || q.Get("carrier") == "true"
	s.respondMTU(w, r, q.Get("method"), strings.TrimSpace(q.Get("local_ip")), strings.TrimSpace(q.Get("remote_ip")),
		q.Get("fec_mode"), port, padding, lanes, reverse, carrier, false)
}

// handleMTUProbe performs a bounded, rate-limited active DF=1 ICMP Path MTU
// probe to a public unicast remote_ip (CSRF-protected POST route).
func (s *Server) handleMTUProbe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Method   string `json:"method"`
		LocalIP  string `json:"local_ip"`
		RemoteIP string `json:"remote_ip"`
		Reverse  bool   `json:"reverse"`
		Carrier  bool   `json:"carrier"`
		Port     int    `json:"port"`
		Padding  int    `json:"padding"`
		Lanes    int    `json:"lanes"`
		FECMode  string `json:"fec_mode"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid MTU probe payload"})
		return
	}
	s.respondMTU(w, r, req.Method, strings.TrimSpace(req.LocalIP), strings.TrimSpace(req.RemoteIP),
		req.FECMode, req.Port, req.Padding, req.Lanes, req.Reverse, req.Carrier, true)
}
