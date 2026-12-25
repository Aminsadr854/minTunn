// Package speedtest measures latency, jitter, loss and 4-stream TCP throughput
// between two servers (or across a tunnel) using a small built-in responder.
package speedtest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mintunn/pkg/tcpmss"
)

const (
	DefaultSpeedPort = 7711
	ctSpeedMagic     = "CT-SPEED/1\n"
	ctSpeedAck       = "CT-SPEED/1 OK\n"
	ctSpeedAckWindow = "CT-SPEED/1 FC\n"
	ctSpeedWindowTag = "CT-SPEED/D-WINDOW/1\n"
	ctEchoMagic      = "CT-ECHO/01\n"
	mtAuthReq        = "MT-AUTH/01\n"
	mtAuthChalPrefix = "MT-CHAL "
	mtAuthRespPrefix = "MT-RESP "
	mtAuthOK         = "MT-AUTH OK\n"
	mtAuthNonceBytes = 16
	mtAuthChalLen    = len(mtAuthChalPrefix) + mtAuthNonceBytes*2 + 1
	mtAuthRespLen    = len(mtAuthRespPrefix) + 64 + 1
	handshakeTimeout = 3 * time.Second
	maxGlobalConns   = 64
	maxPerIPConns    = 16
	ctSpeedStreams   = 8
	ctSpeedBlock     = 32 << 10
	ctSpeedWarmup    = 800 * time.Millisecond
	ctSpeedDuration  = 3 * time.Second
	ctSpeedAckEvery  = 5 * time.Millisecond
	ctSpeedDataStart = 3 * time.Second
	ctUploadInitial  = 4 * ctSpeedBlock
	ctUploadMax      = 32 << 20
)

// ctSpeedStages defines staged stream counts for dual-stage saturation tests.
var ctSpeedStages = []int{4, 16}

// StartServer starts the echo + speed responder on addr with BBR requested on Linux.
func StartServer(addr string) (string, func(), error) {
	return StartServerAuth(addr, "")
}

// StartServerWithToken starts the echo + speed responder on addr requiring HMAC
// challenge-response authentication with token when token is non-empty.
func StartServerWithToken(addr, token string) (string, func(), error) {
	return StartServerAuth(addr, token)
}

// StartServerAuth starts the echo + speed responder on addr requiring HMAC
// challenge-response authentication with token when token is non-empty.
func StartServerAuth(addr, token string) (string, func(), error) {
	ln, err := tcpmss.ListenBBR(addr)
	if err != nil {
		return "", nil, err
	}
	addr, stop := ServeListenerAuth(ln, token)
	return addr, stop, nil
}

// ServeListener runs the echo + speed responder on a listener the caller
// opened, until stop is called.
func ServeListener(ln net.Listener) (string, func()) {
	return ServeListenerAuth(ln, "")
}

// ServeListenerWithToken runs the echo + speed responder on ln requiring HMAC
// challenge-response authentication with token when token is non-empty.
func ServeListenerWithToken(ln net.Listener, token string) (string, func()) {
	return ServeListenerAuth(ln, token)
}

func connRemoteIP(conn net.Conn) string {
	if conn == nil || conn.RemoteAddr() == nil {
		return ""
	}
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		return host
	}
	return conn.RemoteAddr().String()
}

// ServeListenerAuth runs the echo + speed responder on a listener the caller
// opened, enforcing global and per-IP connection caps and optional HMAC
// challenge-response authentication when token is non-empty.
func ServeListenerAuth(ln net.Listener, token string) (string, func()) {
	// Bound concurrent sessions globally and per remote IP, including stalled handshakes.
	var mu sync.Mutex
	active := map[net.Conn]string{}
	perIP := map[string]int{}
	stopped := false
	var once sync.Once
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			ip := connRemoteIP(conn)
			mu.Lock()
			if stopped || len(active) >= maxGlobalConns || (ip != "" && perIP[ip] >= maxPerIPConns) {
				mu.Unlock()
				_ = conn.Close()
				continue
			}
			active[conn] = ip
			if ip != "" {
				perIP[ip]++
			}
			mu.Unlock()
			go func() {
				defer func() {
					mu.Lock()
					if rip, ok := active[conn]; ok {
						delete(active, conn)
						if rip != "" {
							if perIP[rip] <= 1 {
								delete(perIP, rip)
							} else {
								perIP[rip]--
							}
						}
					}
					mu.Unlock()
				}()
				serveSpeedOrEchoWithToken(conn, token)
			}()
		}
	}()
	stop := func() {
		once.Do(func() {
			mu.Lock()
			stopped = true
			_ = ln.Close()
			for c := range active {
				_ = c.Close()
			}
			mu.Unlock()
		})
	}

	return ln.Addr().String(), stop
}

func authMAC(token, nonceHex string) string {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte("mintunn-speedtest-auth|"))
	m.Write([]byte(nonceHex))
	return hex.EncodeToString(m.Sum(nil))
}

func verifyConnAuth(c net.Conn, token string) bool {
	var req [len(mtAuthReq)]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || string(req[:]) != mtAuthReq {
		return false
	}
	var nonce [mtAuthNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false
	}
	nonceHex := hex.EncodeToString(nonce[:])
	if _, err := io.WriteString(c, mtAuthChalPrefix+nonceHex+"\n"); err != nil {
		return false
	}
	var resp [mtAuthRespLen]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return false
	}
	line := string(resp[:])
	if !strings.HasPrefix(line, mtAuthRespPrefix) || !strings.HasSuffix(line, "\n") {
		return false
	}
	gotHex := strings.ToLower(line[len(mtAuthRespPrefix) : len(line)-1])
	expected := authMAC(token, nonceHex)
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(expected)) != 1 {
		return false
	}
	if _, err := io.WriteString(c, mtAuthOK); err != nil {
		return false
	}
	return true
}

func connDeadline(ctx context.Context, d time.Duration) time.Time {
	dl := time.Now().Add(d)
	if ctx != nil {
		if cdl, ok := ctx.Deadline(); ok && cdl.Before(dl) {
			return cdl
		}
	}
	return dl
}

func authenticateConn(ctx context.Context, c net.Conn, token string) error {
	if token == "" {
		return nil
	}
	_ = c.SetDeadline(connDeadline(ctx, handshakeTimeout))
	if _, err := io.WriteString(c, mtAuthReq); err != nil {
		return err
	}
	var chal [mtAuthChalLen]byte
	if _, err := io.ReadFull(c, chal[:]); err != nil {
		return err
	}
	chalStr := string(chal[:])
	if !strings.HasPrefix(chalStr, mtAuthChalPrefix) || !strings.HasSuffix(chalStr, "\n") {
		return errors.New("speed auth challenge mismatch")
	}
	nonceHex := chalStr[len(mtAuthChalPrefix) : len(chalStr)-1]
	if _, err := hex.DecodeString(nonceHex); err != nil || len(nonceHex) != mtAuthNonceBytes*2 {
		return errors.New("speed auth challenge invalid")
	}
	macHex := authMAC(token, nonceHex)
	if _, err := io.WriteString(c, mtAuthRespPrefix+macHex+"\n"); err != nil {
		return err
	}
	var okBuf [len(mtAuthOK)]byte
	if _, err := io.ReadFull(c, okBuf[:]); err != nil {
		return err
	}
	if string(okBuf[:]) != mtAuthOK {
		return errors.New("speed auth rejected")
	}
	return nil
}

func serveSpeedOrEcho(c net.Conn) {
	serveSpeedOrEchoWithToken(c, "")
}

func serveSpeedOrEchoWithToken(c net.Conn, token string) {
	defer c.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	tcpmss.ApplyBBR(c)
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	if token != "" {
		if !verifyConnAuth(c, token) {
			return
		}
		_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	}
	head := make([]byte, len(ctSpeedMagic))
	if _, err := io.ReadFull(c, head[:1]); err != nil {
		return
	}
	if head[0] == recordType {
		serveCarrier(c)
		return
	}
	if _, err := io.ReadFull(c, head[1:]); err != nil {
		return
	}
	if string(head) == ctEchoMagic {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		var buf [64]byte
		for {
			n, err := c.Read(buf[:])
			if err != nil {
				return
			}
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
		}
	}
	if string(head) != ctSpeedMagic {
		return
	}
	var direction [1]byte
	if _, err := io.ReadFull(c, direction[:]); err != nil {
		return
	}
	payload := make([]byte, ctSpeedBlock)
	if _, err := io.ReadFull(c, payload); err != nil {
		return
	}
	// Older clients send a random block and expect the original ACK. Older
	// responders ignore the opt-in prefix and keep their original reply.
	windowed := direction[0] == 'D' && bytes.HasPrefix(payload, []byte(ctSpeedWindowTag))
	reply := ctSpeedAck
	if windowed {
		reply = ctSpeedAckWindow
	}
	if _, err := io.WriteString(c, reply); err != nil {
		return
	}
	var start [1]byte
	if _, err := io.ReadFull(c, start[:]); err != nil || start[0] != 1 {
		return
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if windowed {
		sendWithACKs(context.Background(), c, payload, ctUploadInitial, nil)
		return
	}
	if direction[0] == 'D' {
		for {
			if _, err := c.Write(payload); err != nil {
				return
			}
		}
	}
	receiveWithACKs(c, nil)
}

func receiveWithACKs(c net.Conn, account func(uint64)) {
	// Coalesce cumulative acknowledgements on fast links and flush the final
	// count when the stream ends.
	var total atomic.Uint64
	stopAck, ackDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ackDone)
		tk := time.NewTicker(ctSpeedAckEvery)
		defer tk.Stop()
		var sent uint64
		var ack [8]byte
		for {
			select {
			case <-stopAck:
				return
			case <-tk.C:
			}
			if n := total.Load(); n != sent {
				binary.BigEndian.PutUint64(ack[:], n)
				if _, err := c.Write(ack[:]); err != nil {
					return
				}
				sent = n
			}
		}
	}()
	buf := make([]byte, ctSpeedBlock)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			total.Add(uint64(n))
			if account != nil {
				account(uint64(n))
			}
		}
		if err != nil {
			break
		}
	}
	close(stopAck)
	<-ackDone
	var finalAck [8]byte
	binary.BigEndian.PutUint64(finalAck[:], total.Load())
	_, _ = c.Write(finalAck[:])
}

// SpeedStats holds sustained and whole-second peak throughput for both directions.
type SpeedStats struct {
	DownloadMbps     float64
	DownloadPeakMbps float64
	UploadMbps       float64
	UploadPeakMbps   float64
}

// MeasureSpeed4Streams measures download and upload over parallel TCP streams,
// counting bytes the receiver confirmed.
func MeasureSpeed4Streams(ctx context.Context, targetAddr string, warmup, duration time.Duration) (downMbps, upMbps float64, err error) {
	return MeasureSpeed4StreamsLive(ctx, targetAddr, warmup, duration, nil)
}

// MeasureSpeed4StreamsLive streams ~200ms rolling-window bandwidth samples,
// measuring upload first then download.
func MeasureSpeed4StreamsLive(ctx context.Context, targetAddr string, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (downMbps, upMbps float64, err error) {
	return MeasureSpeed4StreamsLiveAuth(ctx, targetAddr, "", warmup, duration, onSample)
}

// MeasureSpeed4StreamsLiveAuth is MeasureSpeed4StreamsLive with optional HMAC token authentication.
func MeasureSpeed4StreamsLiveAuth(ctx context.Context, targetAddr, token string, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (downMbps, upMbps float64, err error) {
	upMbps, _, err = runDirectionNAuth(ctx, targetAddr, token, 'U', ctSpeedStreams, warmup, duration, onSample)
	if err != nil {
		return 0, 0, err
	}
	downMbps, _, err = runDirectionNAuth(ctx, targetAddr, token, 'D', ctSpeedStreams, warmup, duration, onSample)
	if err != nil {
		return 0, upMbps, err
	}
	return downMbps, upMbps, nil
}

// MeasureSpeedStagedLive measures upload then download across staged stream
// counts (4 and 16 streams), keeping the higher sustained average and the best
// whole-second peak without switching back and forth between directions.
func MeasureSpeedStagedLive(ctx context.Context, targetAddr string, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (SpeedStats, error) {
	return MeasureSpeedStagedLiveAuth(ctx, targetAddr, "", warmup, duration, onSample)
}

// MeasureSpeedStagedLiveAuth is MeasureSpeedStagedLive with optional HMAC token authentication.
func MeasureSpeedStagedLiveAuth(ctx context.Context, targetAddr, token string, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (SpeedStats, error) {
	var out SpeedStats
	runStaged := func(dir byte) (avg, peak float64, err error) {
		for i, n := range ctSpeedStages {
			stageDur := duration
			stageWarm := warmup
			if i > 0 {
				stageWarm = min(warmup, 500*time.Millisecond)
			}
			a, p, e := runDirectionNAuth(ctx, targetAddr, token, dir, n, stageWarm, stageDur, onSample)
			if e != nil {
				if i == 0 {
					return 0, 0, e
				}
				break
			}
			if a > avg {
				avg = a
			}
			if p > peak {
				peak = p
			}
		}
		if peak < avg {
			peak = avg
		}
		return avg, peak, nil
	}
	var err error
	out.UploadMbps, out.UploadPeakMbps, err = runStaged('U')
	if err != nil {
		return out, err
	}
	out.DownloadMbps, out.DownloadPeakMbps, err = runStaged('D')
	if err != nil {
		return out, err
	}
	return out, nil
}

// MeasureDirection4Live runs a single direction ('U' or 'D') over parallel streams.
func MeasureDirection4Live(ctx context.Context, targetAddr string, dir byte, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (float64, error) {
	avg, _, err := runDirectionNAuth(ctx, targetAddr, "", dir, ctSpeedStreams, warmup, duration, onSample)
	return avg, err
}

// MeasureDirectionNLive runs a single direction ('U' or 'D') over numStreams parallel streams.
func MeasureDirectionNLive(ctx context.Context, targetAddr string, dir byte, numStreams int, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (float64, error) {
	avg, _, err := runDirectionNAuth(ctx, targetAddr, "", dir, numStreams, warmup, duration, onSample)
	return avg, err
}

// MeasureDirectionNLiveAuth is MeasureDirectionNLive with optional HMAC token authentication.
func MeasureDirectionNLiveAuth(ctx context.Context, targetAddr, token string, dir byte, numStreams int, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (float64, error) {
	avg, _, err := runDirectionNAuth(ctx, targetAddr, token, dir, numStreams, warmup, duration, onSample)
	return avg, err
}

func isLoopbackTarget(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runDirectionN(parent context.Context, targetAddr string, dir byte, numStreams int, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (avgMbps, peakMbps float64, err error) {
	return runDirectionNAuth(parent, targetAddr, "", dir, numStreams, warmup, duration, onSample)
}

func runDirectionNAuth(parent context.Context, targetAddr, token string, dir byte, numStreams int, warmup, duration time.Duration, onSample func(dir byte, mbps float64)) (avgMbps, peakMbps float64, err error) {
	if numStreams <= 0 {
		numStreams = ctSpeedStreams
	}
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	var received atomic.Uint64
	var firstOnce sync.Once
	firstData := make(chan struct{})
	account := func(n uint64) {
		if n == 0 {
			return
		}
		received.Add(n)
		firstOnce.Do(func() { close(firstData) })
	}
	var connsMu sync.Mutex
	var conns []net.Conn
	ready := make(chan error, numStreams)
	initialFlight := uint64(max(ctSpeedBlock, ctUploadInitial/numStreams))
	dialer := net.Dialer{Timeout: 3 * time.Second, Control: tcpmss.ControlBBR}

	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := dialer.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				ready <- err
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
			defer c.Close()
			stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stopClose()
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetNoDelay(true)
			}
			if err := authenticateConn(ctx, c, token); err != nil {
				ready <- err
				return
			}
			payload := make([]byte, ctSpeedBlock)
			_, _ = rand.Read(payload)
			if dir == 'D' {
				copy(payload, ctSpeedWindowTag)
			}
			_ = c.SetDeadline(connDeadline(ctx, 8*time.Second))
			_, err = c.Write(append([]byte(ctSpeedMagic+string(dir)), payload...))
			ack := make([]byte, len(ctSpeedAck))
			if err == nil {
				_, err = io.ReadFull(c, ack)
			}
			windowed := dir == 'D' && string(ack) == ctSpeedAckWindow
			if err == nil && string(ack) != ctSpeedAck && !windowed {
				err = errors.New("speed handshake mismatch")
			}
			ready <- err
			if err != nil {
				return
			}
			_ = c.SetDeadline(connDeadline(ctx, warmup+duration+ctSpeedDataStart))
			if _, err := c.Write([]byte{1}); err != nil {
				return
			}
			if windowed {
				receiveWithACKs(c, account)
				return
			}
			if dir == 'D' {
				buf := make([]byte, ctSpeedBlock)
				for {
					select {
					case <-ctx.Done():
						return
					default:
					}
					n, rErr := c.Read(buf)
					if n > 0 {
						account(uint64(n))
					}
					if rErr != nil {
						return
					}
				}
			} else {
				sendWithACKs(ctx, c, payload, initialFlight, account)
			}
		}()
	}

	// Begin on the first usable stream. Other streams join as their handshakes
	// finish, so a slow tunnel stream cannot hold the healthy ones idle.
	for i := 0; i < numStreams; i++ {
		select {
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		case err := <-ready:
			if err == nil {
				goto streamReady
			}
			if i == numStreams-1 {
				return 0, 0, err
			}
		}
	}
streamReady:

	// The handshake confirms the control path. Start timing only when the
	// destination actually delivers data or acknowledges upload bytes.
	startup := time.NewTimer(ctSpeedDataStart)
	select {
	case <-firstData:
		startup.Stop()
	case <-ctx.Done():
		startup.Stop()
		return 0, 0, ctx.Err()
	case <-startup.C:
		return 0, 0, errors.New("speed test timed out waiting for confirmed data")
	}

	readLive := received.Load
	if dir == 'U' && !isLoopbackTarget(targetAddr) {
		readLive = func() uint64 {
			connsMu.Lock()
			defer connsMu.Unlock()
			if acked, ok := sumTCPAcked(conns); ok && acked > 0 {
				return acked
			}
			return received.Load()
		}
	}

	if !sampleWindow(ctx, warmup, readLive, func(mbps float64) {
		if onSample != nil {
			onSample(dir, mbps)
		}
	}) {
		return 0, 0, ctx.Err()
	}
	baseline := received.Load()
	t0 := time.Now()
	peak, ok := sampleWindowPeak(ctx, duration, readLive, func(mbps float64) {
		if onSample != nil {
			onSample(dir, mbps)
		}
	})
	if !ok {
		return 0, 0, ctx.Err()
	}
	total := received.Load() - baseline
	elapsed := time.Since(t0).Seconds()
	if elapsed <= 0 {
		return 0, 0, errors.New("zero elapsed time")
	}
	if total == 0 {
		return 0, 0, errors.New("speed test received no confirmed bytes in the measurement window")
	}
	finalMbps := (float64(total) * 8.0) / elapsed / 1e6
	if peak < finalMbps {
		peak = finalMbps
	}
	if onSample != nil {
		onSample(dir, finalMbps)
	}
	return finalMbps, peak, nil
}

// Keep a bounded flight of bytes awaiting the destination's ACK. Starting
// with a small flight leaves room for feedback on busy tunneled connections.
// The flight grows with confirmed traffic so it can fill a high-BDP link.
func sendWithACKs(parent context.Context, c net.Conn, payload []byte, initialFlight uint64, account func(uint64)) {
	ctx, cancel := context.WithCancel(parent)
	progress := make(chan struct{}, 1)
	var confirmed, offered atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		var sent uint64
		block := uint64(len(payload))
		for ctx.Err() == nil {
			ack := confirmed.Load()
			window := initialFlight + min(ack, ctUploadMax-initialFlight)
			if sent-ack+block > window {
				select {
				case <-ctx.Done():
					return
				case <-progress:
					continue
				}
			}
			sent += block
			offered.Store(sent)
			if _, err := c.Write(payload); err != nil {
				_ = c.Close()
				return
			}
		}
	}()
	defer func() {
		cancel()
		_ = c.Close()
		<-done
	}()
	var prior uint64
	var ack [8]byte
	for {
		if _, err := io.ReadFull(c, ack[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint64(ack[:])
		if n > offered.Load() {
			return
		}
		if n > prior {
			confirmed.Store(n)
			select {
			case progress <- struct{}{}:
			default:
			}
			if account != nil {
				account(n - prior)
			}
			prior = n
		}
	}
}

// EchoRTTs opens one connection to targetAddr and measures count round trips
// over that open stream (in milliseconds), so multiplexed or pooled layer-4
// tunnels are measured on an active stream rather than repeated handshakes.
func EchoRTTs(targetAddr string, count int) ([]float64, error) {
	return EchoRTTsLiveContext(context.Background(), targetAddr, count, nil)
}

// EchoRTTsLive measures echo RTTs and calls onStep after each probe.
func EchoRTTsLive(targetAddr string, count int, onStep func(sent int, rtts []float64)) ([]float64, error) {
	return EchoRTTsLiveContext(context.Background(), targetAddr, count, onStep)
}

// EchoRTTsLiveContext measures echo RTTs with context cancellation support.
func EchoRTTsLiveContext(ctx context.Context, targetAddr string, count int, onStep func(sent int, rtts []float64)) ([]float64, error) {
	return EchoRTTsLiveAuth(ctx, targetAddr, "", count, onStep)
}

// EchoRTTsLiveAuth measures echo RTTs with context cancellation and optional HMAC token authentication.
func EchoRTTsLiveAuth(ctx context.Context, targetAddr, token string, count int, onStep func(sent int, rtts []float64)) ([]float64, error) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stopClose()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if err := authenticateConn(ctx, c, token); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(connDeadline(ctx, 5*time.Second))
	if _, err := io.WriteString(c, ctEchoMagic); err != nil {
		return nil, err
	}
	var out []float64
	var msg, reply [32]byte
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		_, _ = rand.Read(msg[:])
		t0 := time.Now()
		_ = c.SetDeadline(connDeadline(ctx, 1500*time.Millisecond))
		_, wErr := c.Write(msg[:])
		_, rErr := io.ReadFull(c, reply[:])
		if wErr == nil && rErr == nil && bytes.Equal(msg[:], reply[:]) {
			out = append(out, float64(time.Since(t0).Microseconds())/1000.0)
		}
		if onStep != nil {
			onStep(i+1, out)
		}
	}
	return out, nil
}

// ProbeEcho measures echo count, RTT, jitter and worst RTT over a target connection.
func ProbeEcho(targetAddr string, count int, onStep func(tried, okCount int)) (okCount, rttMs, jitterMs, worstMs int, err error) {
	return ProbeEchoContext(context.Background(), targetAddr, count, onStep)
}

// ProbeEchoContext measures echo count, RTT, jitter and worst RTT with context cancellation support.
func ProbeEchoContext(ctx context.Context, targetAddr string, count int, onStep func(tried, okCount int)) (okCount, rttMs, jitterMs, worstMs int, err error) {
	return ProbeEchoAuth(ctx, targetAddr, "", count, onStep)
}

// ProbeEchoAuth measures echo count, RTT, jitter and worst RTT with context cancellation
// and optional HMAC token authentication.
func ProbeEchoAuth(ctx context.Context, targetAddr, token string, count int, onStep func(tried, okCount int)) (okCount, rttMs, jitterMs, worstMs int, err error) {
	c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	defer c.Close()
	stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stopClose()
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if err := authenticateConn(ctx, c, token); err != nil {
		return 0, 0, 0, 0, err
	}
	_ = c.SetDeadline(connDeadline(ctx, 5*time.Second))
	if _, err := io.WriteString(c, ctEchoMagic); err != nil {
		return 0, 0, 0, 0, err
	}

	var rtts []time.Duration
	var msg [32]byte
	var reply [32]byte
	for i := 1; i <= count; i++ {
		if ctx.Err() != nil {
			return len(rtts), 0, 0, 0, ctx.Err()
		}
		_, _ = rand.Read(msg[:])
		t0 := time.Now()
		_ = c.SetDeadline(connDeadline(ctx, 1500*time.Millisecond))
		_, wErr := c.Write(msg[:])
		_, rErr := io.ReadFull(c, reply[:])
		if wErr == nil && rErr == nil && bytes.Equal(msg[:], reply[:]) {
			rtts = append(rtts, time.Since(t0))
		}
		if onStep != nil {
			onStep(i, len(rtts))
		}
	}
	if len(rtts) == 0 {
		return 0, 0, 0, 0, errors.New("0 echoes returned")
	}
	var sum time.Duration
	worst := rtts[0]
	for _, d := range rtts {
		sum += d
		if d > worst {
			worst = d
		}
	}
	avg := sum / time.Duration(len(rtts))
	var dev time.Duration
	for _, d := range rtts {
		if d > avg {
			dev += d - avg
		} else {
			dev += avg - d
		}
	}
	jit := dev / time.Duration(len(rtts))
	rttMs = int(avg.Milliseconds())
	if rttMs == 0 {
		rttMs = 1
	}
	return len(rtts), rttMs, int(jit.Milliseconds()), int(worst.Milliseconds()), nil
}

// ProbeRTTAndLoss measures TCP connect time (one round trip) count times.
// A connect that does not finish within timeout counts as lost.
func ProbeRTTAndLoss(targetAddr string, count int, timeout time.Duration) (minMs, avgMs, maxMs, jitterMs, lossPct float64) {
	return ProbeRTTAndLossContext(context.Background(), targetAddr, count, timeout)
}

// ProbeRTTAndLossContext measures TCP connect time (one round trip) count times,
// aborting promptly if ctx is cancelled.
func ProbeRTTAndLossContext(ctx context.Context, targetAddr string, count int, timeout time.Duration) (minMs, avgMs, maxMs, jitterMs, lossPct float64) {
	if count <= 0 {
		count = 20
	}
	dialer := net.Dialer{Timeout: timeout}
	var samples []float64
	lost := 0
	attempted := 0
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		attempted++
		t0 := time.Now()
		c, err := dialer.DialContext(ctx, "tcp", targetAddr)
		if err != nil {
			if ctx.Err() != nil {
				attempted--
				break
			}
			lost++
			continue
		}
		rtt := float64(time.Since(t0).Microseconds()) / 1000.0
		_ = c.Close()
		samples = append(samples, rtt)
		if i+1 < count && !sleepCtx(ctx, 15*time.Millisecond) {
			break
		}
	}
	if attempted == 0 || len(samples) == 0 {
		return 0, 0, 0, 0, 100.0
	}
	lossPct = (float64(lost) / float64(attempted)) * 100.0
	minMs = samples[0]
	maxMs = samples[0]
	sum := 0.0
	for _, s := range samples {
		if s < minMs {
			minMs = s
		}
		if s > maxMs {
			maxMs = s
		}
		sum += s
	}
	avgMs = sum / float64(len(samples))
	if len(samples) > 1 {
		diffSum := 0.0
		for i := 1; i < len(samples); i++ {
			diffSum += math.Abs(samples[i] - samples[i-1])
		}
		jitterMs = diffSum / float64(len(samples)-1)
	}
	return minMs, avgMs, maxMs, jitterMs, lossPct
}

// Result is one link test between this server and target.
type Result struct {
	Target           string  `json:"target"`
	MinMs            float64 `json:"min_ms"`
	AvgMs            float64 `json:"avg_ms"`
	MaxMs            float64 `json:"max_ms"`
	JitterMs         float64 `json:"jitter_ms"`
	LossPct          float64 `json:"loss_pct"`
	DownloadMbps     float64 `json:"download_mbps"`
	DownloadPeakMbps float64 `json:"download_peak_mbps,omitempty"`
	UploadMbps       float64 `json:"upload_mbps"`
	UploadPeakMbps   float64 `json:"upload_peak_mbps,omitempty"`
	SpeedError       string  `json:"speed_error,omitempty"`
	Recommended      string  `json:"recommended"`
	Reason           string  `json:"reason"`
}

// Run probes target (host:port running StartServer) and measures throughput.
func Run(ctx context.Context, target string, probes int) Result {
	return RunLiveAuth(ctx, target, "", probes, nil)
}

// RunAuth probes target with optional HMAC token authentication and measures throughput.
func RunAuth(ctx context.Context, target, token string, probes int) Result {
	return RunLiveAuth(ctx, target, token, probes, nil)
}

// RunLive probes target and streams live download/upload samples via onSample.
func RunLive(ctx context.Context, target string, probes int, onSample func(dir byte, mbps float64)) Result {
	return RunLiveAuth(ctx, target, "", probes, onSample)
}

// RunLiveAuth probes target with optional HMAC token authentication and streams
// live download/upload samples via onSample.
func RunLiveAuth(ctx context.Context, target, token string, probes int, onSample func(dir byte, mbps float64)) Result {
	r := Result{Target: target}
	r.MinMs, r.AvgMs, r.MaxMs, r.JitterMs, r.LossPct = ProbeRTTAndLossContext(ctx, target, probes, 1500*time.Millisecond)
	if ctx.Err() != nil {
		r.SpeedError = ctx.Err().Error()
	} else if r.LossPct < 100 {
		st, err := MeasureSpeedStagedLiveAuth(ctx, target, token, ctSpeedWarmup, ctSpeedDuration, onSample)
		r.DownloadMbps, r.DownloadPeakMbps = st.DownloadMbps, st.DownloadPeakMbps
		r.UploadMbps, r.UploadPeakMbps = st.UploadMbps, st.UploadPeakMbps
		if err != nil {
			r.SpeedError = err.Error()
		}
	}
	r.Recommended, r.Reason = Recommend(r.LossPct, r.JitterMs)
	return r
}

// Recommend picks a transport family for the measured loss and jitter.
func Recommend(lossPct, jitterMs float64) (method, reason string) {
	switch {
	case lossPct >= 100:
		return "-", "the target did not answer; start the responder there (mintunn speedtest-server) and open its port"
	case lossPct == 0 && jitterMs < 5:
		return "gre / 6to4 / ipip", "clean link: kernel tunnels have the lowest overhead and CPU cost"
	case lossPct < 2:
		return "game-dtls / wg-stealth", "light loss or jitter: an encrypted UDP transport rides through it"
	default:
		return "rudp-fec", "noticeable loss: 2+1 XOR parity rebuilds single lost packets without retransmission"
	}
}

// Format renders r as an aligned text block for the terminal and the panel.
func Format(r Result) string {
	var b strings.Builder
	row := func(k, v string) { fmt.Fprintf(&b, "%-14s %s\n", k, v) }
	row("Target", r.Target)
	if r.LossPct >= 100 {
		row("Latency", "unreachable")
	} else {
		row("Latency", fmt.Sprintf("min %.1f / avg %.1f / max %.1f ms", r.MinMs, r.AvgMs, r.MaxMs))
		row("Jitter", fmt.Sprintf("%.1f ms", r.JitterMs))
	}
	row("Loss", fmt.Sprintf("%.1f%%", r.LossPct))
	switch {
	case r.SpeedError != "":
		row("Speed", "failed: "+r.SpeedError)
	case r.LossPct < 100:
		if r.DownloadPeakMbps > r.DownloadMbps {
			row("Download", fmt.Sprintf("%.1f Mbps (max %.1f)", r.DownloadMbps, r.DownloadPeakMbps))
		} else {
			row("Download", fmt.Sprintf("%.1f Mbps", r.DownloadMbps))
		}
		if r.UploadPeakMbps > r.UploadMbps {
			row("Upload", fmt.Sprintf("%.1f Mbps (max %.1f)", r.UploadMbps, r.UploadPeakMbps))
		} else {
			row("Upload", fmt.Sprintf("%.1f Mbps", r.UploadMbps))
		}
	}
	row("Suggested", r.Recommended)
	row("", r.Reason)
	return b.String()
}
