package main

import (
	"bufio"
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"mintunn/pkg/catalog"
	"mintunn/pkg/crypto"
	"mintunn/pkg/l4"
	"mintunn/pkg/streamtls"
	"mintunn/pkg/tcpmss"
)

const (
	revPoolStreams       = 8                // default (TURBO) parallel TCP streams
	revMaxConns          = 128              // passive side caps concurrent established streams
	revMaxPending        = 128              // passive side caps concurrent pending handshakes
	revQueueLen          = 2048             // default (TURBO) packets queued per stream before tail drop
	revDialRetry         = 2 * time.Second  //
	revHeartbeat         = 10 * time.Second // empty frame on an idle stream
	revIdleTimeout       = 35 * time.Second // no frame at all for this long = dead stream
	revStreamIDLen       = 16               // random stream ID carried in the handshake
	revChallengeLen      = 16               // server-generated random challenge nonce for non-TLS handshake
	revMaxHandshakeFrame = 1024             // bound pre-auth handshake frame reads to <= 1 KiB
	revMaxFramePayload   = 65530            // max sealed ciphertext size accepted by writeFrame
)

func carrierProfileTuning(profile string) (streams, bufSize, queueLen int, busyPoll bool) {
	switch p, _ := catalog.NormalizeProfile(profile); p {
	case catalog.ProfileHyper:
		return 16, 512 << 10, 4096, true
	case catalog.ProfileTurbo:
		return 8, 256 << 10, 2048, false
	default: // ProfileEco
		return 4, 128 << 10, 1024, false
	}
}

func stealthWSPath(secret string) string {
	sum := sha256.Sum256([]byte("mintunn-stealth-ws|" + secret))
	return "/" + hex.EncodeToString(sum[:8])
}

// revCarrier implements the encrypted multi-stream carrier used by:
//   - Reverse frp+ and Direct TURBO/HYPER kernel tunnels (over mt-<name>-r)
//   - Stealth TCP (stealth-tcp) and Stealth WebSocket (stealth-ws) L3 TUN tunnels (directly over mt-<name>)
//
// Each inner flow is pinned to one stream by a hash of its inner 5-tuple, so a TCP
// connection inside the tunnel is never reordered across streams (reordering makes
// the inner TCP fall back to fast retransmit and collapses throughput). Every stream
// has its own queue and writer goroutine, so one slow stream never stalls the others.
type revCarrier struct {
	cfg      config
	tls      *tls.Config
	tlsOpts  streamtls.Options
	pending  func(net.Conn) func()
	tx, rx   *crypto.FastAEAD
	dev      io.ReadWriteCloser
	l2       bool // carrier device is a TAP (EoIP/EtherIP): frames start with Ethernet
	streams  int
	bufSize  int
	queueLen int
	busyPoll bool

	ctx          context.Context
	cancel       context.CancelFunc
	fatal        chan error
	devCloseOnce sync.Once

	mu    sync.RWMutex
	conns []*revStream
}

type revStream struct {
	c       net.Conn
	tx      *crypto.FastAEAD
	q       chan *[]byte
	done    chan struct{}
	once    sync.Once
	queueMu sync.Mutex
}

var revPktPool = sync.Pool{New: func() any { b := make([]byte, maxPacket); return &b }}

func getRevPkt() *[]byte {
	bp := revPktPool.Get().(*[]byte)
	if cap(*bp) < maxPacket {
		b := make([]byte, maxPacket)
		bp = &b
	}
	*bp = (*bp)[:cap(*bp)]
	return bp
}

func putRevPkt(bp *[]byte) {
	if bp == nil || cap(*bp) < maxPacket {
		return
	}
	*bp = (*bp)[:cap(*bp)]
	revPktPool.Put(bp)
}

const (
	revSecureWSBufferSize = 17 << 10
	revSecureWSProtocol   = "tun-stealth-ws-v1"
)

func runReverseCarrier(cfg config) error {
	sigCtx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stopSig()

	r, err := newRevCarrierContext(sigCtx, cfg)
	if err != nil {
		return err
	}
	defer r.cancel()
	carrierCfg := cfg
	if cfg.kind != "wireguard" && !isUDPCrypt(cfg.kind) && cfg.kind != "eoip" && cfg.kind != "etherip" {
		carrierCfg.dev = cfg.dev + "-r"
		carrierCfg.kind = "dtls-1.3" // carrier device is always L3 TUN
	}
	dev, err := openDevice(carrierCfg, false)
	if err != nil {
		return err
	}
	r.dev = dev
	r.l2 = carrierCfg.kind == "eoip" || carrierCfg.kind == "etherip"

	transport := r.dialKharej
	if cfg.isPassive() {
		transport = r.serveIran
	} else {
		markReady(cfg)
	}
	err = r.run(transport)
	if sigCtx.Err() != nil {
		return nil
	}
	return err
}

// Any failed data-plane worker terminates the engine so systemd can recover it.
func (r *revCarrier) run(transport func() error) error {
	defer r.shutdown()
	stopShutdown := context.AfterFunc(r.ctx, func() { r.shutdown() })
	defer stopShutdown()
	results := make(chan error, 2)
	go func() { results <- r.deviceToStreams() }()
	go func() { results <- transport() }()
	select {
	case err := <-results:
		return err
	case err := <-r.fatal:
		return err
	}
}

func (r *revCarrier) fail(err error) {
	select {
	case r.fatal <- err:
	default:
	}
}

func (r *revCarrier) shutdown() {
	r.cancel()
	r.mu.Lock()
	conns := r.conns
	r.conns = nil
	r.mu.Unlock()
	var wg sync.WaitGroup
	for _, st := range conns {
		wg.Add(1)
		go func(s *revStream) {
			defer wg.Done()
			s.close()
		}(st)
	}
	wg.Wait()
	r.devCloseOnce.Do(func() {
		if r.dev != nil {
			_ = r.dev.Close()
		}
	})
}

func isUDPCrypt(kind string) bool {
	m, ok := catalog.LookupMethod(kind)
	return ok && m.Crypt()
}

func newRevCarrier(cfg config) (*revCarrier, error) {
	return newRevCarrierContext(context.Background(), cfg)
}

func newRevCarrierContext(parent context.Context, cfg config) (*revCarrier, error) {
	var tlsCfg *tls.Config
	var tlsOpts streamtls.Options
	var tx, rx *crypto.FastAEAD
	var err error
	if cfg.streamTLS {
		tlsOpts = streamtls.Options{Padding: cfg.streamPadding, Jitter: cfg.streamJitter}
		if err := tlsOpts.Validate(); err != nil {
			return nil, err
		}
		if cfg.isPassive() {
			tlsCfg, err = streamtls.ServerConfig(cfg.streamIdentityPath)
		} else {
			tlsCfg, err = streamtls.ClientConfig(cfg.streamPin)
		}
		if err != nil {
			return nil, err
		}
		cfg.padding = 0 // streamtls supplies padding for this carrier
	} else {
		tx, rx, err = revCiphers(cfg, "rev|")
		if err != nil {
			return nil, err
		}
	}
	streams, bufSize, queueLen, busyPoll := carrierProfileTuning(cfg.profile)
	ctx, cancel := context.WithCancel(parent)
	return &revCarrier{
		cfg: cfg, tls: tlsCfg, tlsOpts: tlsOpts,
		pending: l4.NewPendingHandshakeLimit(),
		tx:      tx, rx: rx,
		streams: streams, bufSize: bufSize, queueLen: queueLen, busyPoll: busyPoll,
		ctx: ctx, cancel: cancel, fatal: make(chan error, 1),
	}, nil
}

func tuneTCP(c net.Conn, busyPoll bool) {
	if wc, ok := c.(*stealthWSConn); ok {
		c = wc.c.UnderlyingConn()
	}
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAliveConfig(net.KeepAliveConfig{
			Enable:   true,
			Idle:     10 * time.Second,
			Interval: 3 * time.Second,
			Count:    3,
		})
		setTCPUserTimeout(tc, 20*time.Second)
		tcpmss.ApplyBBR(tc)
		if busyPoll {
			setTCPBusyPoll(tc, 50)
		}
		// Leave TCP buffers to kernel autotuning; fixed SO_RCVBUF locks receive growth.
	}
}

func (r *revCarrier) secureStream(c net.Conn, server bool) (net.Conn, error) {
	if r.tls == nil {
		return c, nil
	}
	tuneTCP(c, r.busyPoll)
	if r.cfg.kind == "stealth-ws" {
		token := crypto.DeriveSubkey(r.cfg.secret, "rev-websocket-transport")
		defer clear(token[:])
		return streamtls.WrapWebSocket(r.ctx, c, r.tls, server, string(token[:]), revSecureWSProtocol, r.tlsOpts)
	}
	return streamtls.Wrap(r.ctx, c, r.tls, server, r.tlsOpts)
}

func (r *revCarrier) wsPath() string {
	if r.tls != nil {
		return "/ws"
	}
	return stealthWSPath(r.cfg.secret)
}

func revCiphers(cfg config, label string) (tx, rx *crypto.FastAEAD, err error) {
	peerRole := catalog.PeerRole(cfg.role)
	if tx, err = crypto.NewFastAEAD(cfg.secret, label+cfg.role+">"+peerRole); err != nil {
		return nil, nil, err
	}
	if rx, err = crypto.NewFastAEAD(cfg.secret, label+peerRole+">"+cfg.role); err != nil {
		return nil, nil, err
	}
	return tx, rx, nil
}

func (r *revCarrier) handshakeCiphers(c net.Conn) (tx, rx *crypto.FastAEAD, err error) {
	if r.tls == nil {
		return r.tx, r.rx, nil
	}
	// The session binding keeps token proofs and nonce sequences independent
	// of other streams, even across a peer restart or clock change.
	binding, err := streamtls.ExportKeyingMaterial(c, "EXPORTER-mintunn-tun-token-v1", []byte(r.cfg.kind), 32)
	if err != nil {
		return nil, nil, err
	}
	return revCiphers(r.cfg, "rev-tls-handshake|"+hex.EncodeToString(binding)+"|")
}

// Each stream needs an independent replay window because streams run at
// different speeds.
func (r *revCarrier) streamCiphers(seed []byte) (tx, rx *crypto.FastAEAD, err error) {
	if len(seed) == 0 {
		return r.tx, r.rx, nil
	}
	label := "rev-stream|"
	if r.tls != nil {
		label = "rev-tls-stream|"
	}
	return revCiphers(r.cfg, label+hex.EncodeToString(seed)+"|")
}

// openStream returns the dialer's stream keys after its authenticated handshake.
func (r *revCarrier) openStream(c net.Conn) (tx, rx *crypto.FastAEAD, err error) {
	stopClose := context.AfterFunc(r.ctx, func() { _ = c.Close() })
	defer stopClose()

	tokenTx, tokenRx, err := r.handshakeCiphers(c)
	if err != nil {
		return nil, nil, err
	}
	id := make([]byte, revStreamIDLen)
	if _, err = crand.Read(id); err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(5 * time.Second)
	var hdr [5]byte
	var hsBody [revMaxHandshakeFrame]byte
	var hsPlain [revMaxHandshakeFrame]byte
	var wireBuf [5 + revMaxHandshakeFrame]byte

	if r.tls == nil {
		// Non-TLS challenge-response prevents cross-restart handshake replay.
		_ = c.SetReadDeadline(deadline)
		defer c.SetReadDeadline(time.Time{})
		chalFrame, err := readFrame(c, hdr[:], hsBody[:])
		if err != nil {
			return nil, nil, err
		}
		challenge, err := tokenRx.Open(hsPlain[:0], chalFrame)
		if err != nil || len(challenge) != revChallengeLen {
			return nil, nil, errors.New("stream challenge authentication failed")
		}
		_ = c.SetReadDeadline(time.Time{})
		_ = c.SetWriteDeadline(deadline)
		if err = writeFrame(c, tokenTx.SealWithAAD(nil, id, r.cfg.padding, challenge), wireBuf[:]); err != nil {
			return nil, nil, err
		}
		_ = c.SetWriteDeadline(time.Time{})
		seed := make([]byte, len(id)+len(challenge))
		copy(seed, id)
		copy(seed[len(id):], challenge)
		return r.streamCiphers(seed)
	}

	_ = c.SetReadDeadline(deadline)
	defer c.SetReadDeadline(time.Time{})
	_ = c.SetWriteDeadline(deadline)
	if err = writeFrame(c, tokenTx.Seal(nil, id, r.cfg.padding), wireBuf[:]); err != nil {
		return nil, nil, err
	}
	_ = c.SetWriteDeadline(time.Time{})
	tx, rx, err = r.streamCiphers(id)
	if err != nil {
		return nil, nil, err
	}
	frame, err := readFrame(c, hdr[:], hsBody[:revStreamIDLen+tokenRx.Overhead()])
	if err != nil {
		return nil, nil, err
	}
	ack, err := tokenRx.Open(hsPlain[:0], frame)
	if err != nil || subtle.ConstantTimeCompare(id, ack) != 1 {
		return nil, nil, errors.New("stream token confirmation failed")
	}
	return tx, rx, nil
}

func (r *revCarrier) addConn(c net.Conn, tx *crypto.FastAEAD) *revStream {
	qLen := r.queueLen
	if qLen <= 0 {
		qLen = revQueueLen
	}
	st := &revStream{c: c, tx: tx, q: make(chan *[]byte, qLen), done: make(chan struct{})}
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		st.close()
		return nil
	}
	if len(r.conns) >= revMaxConns { // drop the oldest stream, it is the most likely stale one
		r.conns[0].close()
		r.conns = r.conns[1:]
	}
	r.conns = append(r.conns, st)
	r.mu.Unlock()
	go r.writer(st)
	return st
}

func (st *revStream) close() {
	st.once.Do(func() {
		st.queueMu.Lock()
		close(st.done)
		st.queueMu.Unlock()
		_ = st.c.Close()
	})
}

// Serialize enqueue with close so no packet is stranded after writer cleanup.
func (st *revStream) enqueue(bp *[]byte) bool {
	st.queueMu.Lock()
	defer st.queueMu.Unlock()
	select {
	case <-st.done:
		return false
	default:
	}
	select {
	case st.q <- bp:
		return true
	default:
		return false
	}
}

func (r *revCarrier) removeConn(st *revStream) {
	r.mu.Lock()
	for i, existing := range r.conns {
		if existing == st {
			r.conns = append(r.conns[:i], r.conns[i+1:]...)
			break
		}
	}
	r.mu.Unlock()
	st.close()
}

func (r *revCarrier) pickConn(h uint32) *revStream {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.conns) == 0 {
		return nil
	}
	return r.conns[h%uint32(len(r.conns))]
}

// writer seals and sends one stream's queue. Writes are coalesced in a bufio.Writer
// and flushed when the queue runs dry, so a burst costs one syscall, not one per packet.
func (r *revCarrier) writer(st *revStream) {
	defer func() {
		r.removeConn(st)
		for {
			select {
			case bp := <-st.q:
				putRevPkt(bp)
			default:
				return
			}
		}
	}()
	bufSize := r.bufSize
	if bufSize <= 0 {
		bufSize = 256 << 10
	}
	flushAt := bufSize * 3 / 4
	bw := bufio.NewWriterSize(st.c, bufSize)
	sealBuf := make([]byte, 0, maxPacket+256)
	wireBuf := make([]byte, 5+maxPacket+256)
	hb := time.NewTicker(revHeartbeat)
	defer hb.Stop()
	sent := false
	var lastOversizeLog time.Time
	flush := func() error {
		if bw.Buffered() == 0 {
			return nil
		}
		_ = st.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		return bw.Flush()
	}
	send := func(p []byte) bool {
		if len(p)+st.tx.Overhead()+int(r.cfg.padding) > revMaxFramePayload {
			if now := time.Now(); now.Sub(lastOversizeLog) >= 10*time.Second {
				lastOversizeLog = now
				log.Printf("reverse carrier: dropping oversized packet (%d bytes)", len(p))
			}
			return true
		}
		ct := st.tx.Seal(sealBuf[:0], p, r.cfg.padding)
		if len(ct) > revMaxFramePayload {
			return true
		}
		if bw.Available() < 5+len(ct) {
			_ = st.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
		}
		return writeFrame(bw, ct, wireBuf) == nil
	}
	for {
		select {
		case <-st.done:
			return
		case <-hb.C:
			if !sent && (!send(nil) || flush() != nil) {
				r.removeConn(st)
				return
			}
			sent = false
		case bp := <-st.q:
			p := *bp
			ok := send(p)
			putRevPkt(bp)
			for ok && len(st.q) > 0 && bw.Buffered() < flushAt {
				bp = <-st.q
				ok = send(*bp)
				putRevPkt(bp)
			}
			if !ok || flush() != nil {
				r.removeConn(st)
				return
			}
			sent = true
		}
	}
}

// writeFrame writes a TLS 1.2 ApplicationData record header [0x17, 0x03, 0x03, len(2B)] + sealed payload.
func writeFrame(w io.Writer, ct []byte, buf []byte) error {
	if len(ct) > revMaxFramePayload {
		return errors.New("frame too large")
	}
	if len(buf) < 5+len(ct) {
		return io.ErrShortBuffer
	}
	buf[0], buf[1], buf[2] = 0x17, 0x03, 0x03
	binary.BigEndian.PutUint16(buf[3:5], uint16(len(ct)))
	copy(buf[5:], ct)
	n, err := w.Write(buf[:5+len(ct)])
	if err == nil && n != 5+len(ct) {
		return io.ErrShortWrite
	}
	return err
}

func readFrame(rd io.Reader, hdr, body []byte) ([]byte, error) {
	if _, err := io.ReadFull(rd, hdr[:5]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x17 || hdr[1] != 0x03 || hdr[2] != 0x03 {
		return nil, errors.New("invalid TLS record frame")
	}
	n := int(binary.BigEndian.Uint16(hdr[3:5]))
	if n > len(body) {
		return nil, errors.New("frame exceeds buffer")
	}
	if _, err := io.ReadFull(rd, body[:n]); err != nil {
		return nil, err
	}
	return body[:n], nil
}

func (r *revCarrier) deviceToStreams() error {
	for {
		bp := getRevPkt()
		buf := *bp
		n, err := r.dev.Read(buf)
		if err != nil {
			putRevPkt(bp)
			return fmt.Errorf("reverse carrier read device: %w", err)
		}
		pkt := buf[:n]
		if r.l2 {
			pkt = etherInner(pkt)
		}
		st := r.pickConn(flowHash(pkt))
		if st == nil {
			putRevPkt(bp)
			continue
		}
		*bp = buf[:n]
		if !st.enqueue(bp) { // closed or full: tail drop, never block the device
			putRevPkt(bp)
		}
	}
}

func isTransientTunWriteErr(err error) bool {
	return errors.Is(err, syscall.EINVAL) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EWOULDBLOCK)
}

// An accepted stream starts without keys and must authenticate before admission.
func (r *revCarrier) serveConn(c net.Conn, tx, rx *crypto.FastAEAD) {
	r.serveConnPending(c, tx, rx, nil)
}

func (r *revCarrier) serveConnPending(c net.Conn, tx, rx *crypto.FastAEAD, releaseSlot func()) {
	var releaseOnce sync.Once
	var releaseLimit func()
	releasePending := func() {
		releaseOnce.Do(func() {
			if releaseLimit != nil {
				releaseLimit()
			}
			if releaseSlot != nil {
				releaseSlot()
			}
		})
	}
	defer releasePending()

	if !r.cfg.path.Accepts(c.RemoteAddr()) {
		_ = c.Close()
		return
	}
	accepted := tx == nil || rx == nil
	if accepted && r.pending != nil {
		releaseLimit = r.pending(c)
		if releaseLimit == nil {
			_ = c.Close()
			return
		}
	}
	rawConn := c
	stopClose := context.AfterFunc(r.ctx, func() { _ = rawConn.Close() })
	defer stopClose()

	if r.tls == nil {
		tuneTCP(c, r.busyPoll)
	} else if accepted {
		wrapped, err := r.secureStream(c, true)
		if err != nil {
			_ = rawConn.Close()
			return
		}
		c = wrapped
	}

	// Authenticate using small stack buffers (<= 1 KiB) before allocating
	// large data-plane buffers so unauthenticated peers cannot amplify memory.
	if accepted {
		tokenTx, tokenRx, err := r.handshakeCiphers(c)
		if err != nil {
			_ = c.Close()
			return
		}
		var hdr [5]byte
		var hsBody [revMaxHandshakeFrame]byte
		var hsPlain [revMaxHandshakeFrame]byte
		var wireBuf [5 + revMaxHandshakeFrame]byte

		if r.tls == nil {
			var challenge [revChallengeLen]byte
			if _, err := crand.Read(challenge[:]); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := writeFrame(c, tokenTx.Seal(nil, challenge[:], r.cfg.padding), wireBuf[:]); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetWriteDeadline(time.Time{})
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			ct, err := readFrame(c, hdr[:], hsBody[:])
			if err != nil {
				_ = c.Close()
				return
			}
			id, err := tokenRx.OpenWithAAD(hsPlain[:0], ct, challenge[:])
			if err != nil || len(id) != revStreamIDLen {
				_ = c.Close()
				return
			}
			seed := make([]byte, len(id)+len(challenge))
			copy(seed, id)
			copy(seed[len(id):], challenge[:])
			if tx, rx, err = r.streamCiphers(seed); err != nil {
				_ = c.Close()
				return
			}
		} else {
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			ct, err := readFrame(c, hdr[:], hsBody[:])
			if err != nil {
				_ = c.Close()
				return
			}
			id, err := tokenRx.Open(hsPlain[:0], ct)
			if err != nil || len(id) != revStreamIDLen {
				_ = c.Close()
				return
			}
			if tx, rx, err = r.streamCiphers(id); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := writeFrame(c, tokenTx.Seal(nil, id, 0), wireBuf[:]); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetWriteDeadline(time.Time{})
		}
	}
	// Handshake is complete: release pending-auth admission before entering the
	// established data loop so authenticated streams do not consume pending slots.
	releasePending()

	bufSize := r.bufSize
	if bufSize <= 0 {
		bufSize = 256 << 10
	}
	br := bufio.NewReaderSize(c, bufSize)
	var hdr [5]byte
	body := make([]byte, maxPacket+256)
	plainBuf := make([]byte, maxPacket)

	st := r.addConn(c, tx)
	if st == nil {
		return
	}
	defer r.removeConn(st)

	var lastWriteDropLog time.Time
	for {
		_ = c.SetReadDeadline(time.Now().Add(revIdleTimeout))
		ct, err := readFrame(br, hdr[:], body)
		if err != nil {
			return
		}
		plain, err := rx.Open(plainBuf[:0], ct)
		if err != nil {
			return
		}
		if len(plain) == 0 { // heartbeat
			continue
		}
		n, err := r.dev.Write(plain)
		if err == nil && n != len(plain) {
			err = io.ErrShortWrite
		}
		if err != nil {
			if isTransientTunWriteErr(err) {
				if now := time.Now(); now.Sub(lastWriteDropLog) >= 10*time.Second {
					lastWriteDropLog = now
					log.Printf("reverse carrier: dropping packet on transient device write error: %v", err)
				}
				continue
			}
			r.fail(fmt.Errorf("reverse carrier write device: %w", err))
			return
		}
	}
}

func (r *revCarrier) serveIran() error {
	ln, err := tcpmss.Listen(net.JoinHostPort(r.cfg.path.LocalHost(), strconv.Itoa(r.cfg.port)))
	if err != nil {
		return fmt.Errorf("listen %s tcp :%d: %w", r.cfg.kind, r.cfg.port, err)
	}
	markReady(r.cfg)
	if r.cfg.kind == "stealth-ws" {
		log.Printf("stealth-ws [%s] listening on :%d (waiting for peer WebSocket streams)", catalog.ProfileLabel(r.cfg.profile), r.cfg.port)
		return r.serveWSListener(ln, revMaxPending)
	}
	log.Printf("%s [%s] carrier listening on tcp :%d (waiting for peer to dial in)", r.cfg.kind, catalog.ProfileLabel(r.cfg.profile), r.cfg.port)
	return r.serveListener(ln, revMaxPending)
}

func (r *revCarrier) wsBufferSize() int {
	if r.cfg.streamTLS {
		return revSecureWSBufferSize
	}
	if r.bufSize <= 0 {
		return 256 << 10
	}
	return r.bufSize
}

type remoteAddrString string

func (a remoteAddrString) Network() string { return "tcp" }
func (a remoteAddrString) String() string  { return string(a) }

func (r *revCarrier) serveWSListener(ln net.Listener, limit int) error {
	defer ln.Close()
	path := r.wsPath()
	pendingSlots := make(chan struct{}, limit)
	bufSize := r.wsBufferSize()
	up := websocket.Upgrader{
		ReadBufferSize:  bufSize,
		WriteBufferSize: bufSize,
		CheckOrigin:     func(*http.Request) bool { return true },
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(rw http.ResponseWriter, req *http.Request) {
		if !r.cfg.path.Accepts(remoteAddrString(req.RemoteAddr)) {
			http.NotFound(rw, req)
			return
		}
		if subtle.ConstantTimeCompare([]byte(req.URL.Path), []byte(path)) != 1 || !websocket.IsWebSocketUpgrade(req) {
			http.NotFound(rw, req)
			return
		}
		select {
		case pendingSlots <- struct{}{}:
		default:
			http.Error(rw, "too many pending streams", http.StatusServiceUnavailable)
			return
		}
		var relOnce sync.Once
		releaseSlot := func() { relOnce.Do(func() { <-pendingSlots }) }
		defer releaseSlot()
		ws, err := up.Upgrade(rw, req, nil)
		if err != nil {
			return
		}
		r.serveConnPending(r.newWSConn(ws), nil, nil, releaseSlot)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	l4.SetWebSocketAdmission(srv, nil)
	stopClose := context.AfterFunc(r.ctx, func() { _ = srv.Close() })
	defer stopClose()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return net.ErrClosed
	}
	return err
}

func (r *revCarrier) dialStream(target string) (net.Conn, error) {
	if r.cfg.kind == "stealth-ws" {
		host := r.cfg.sni
		if host == "" {
			host = r.cfg.remoteIP
		}
		bufSize := r.wsBufferSize()
		d := websocket.Dialer{
			HandshakeTimeout: 10 * time.Second,
			ReadBufferSize:   bufSize,
			WriteBufferSize:  bufSize,
			NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				nd := net.Dialer{LocalAddr: r.cfg.path.TCPSource(), Timeout: 5 * time.Second, Control: tcpmss.Control}
				return nd.DialContext(ctx, network, target)
			},
		}
		u := (&url.URL{
			Scheme: "ws",
			Host:   net.JoinHostPort(host, strconv.Itoa(r.cfg.port)),
			Path:   r.wsPath(),
		}).String()
		var headers http.Header
		if r.cfg.streamTLS {
			headers = http.Header{"User-Agent": {""}}
		}
		ws, resp, err := d.DialContext(r.ctx, u, headers)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err != nil {
			return nil, err
		}
		return r.secureStream(r.newWSConn(ws), false)
	}
	nd := net.Dialer{LocalAddr: r.cfg.path.TCPSource(), Timeout: 5 * time.Second, Control: tcpmss.Control}
	c, err := nd.DialContext(r.ctx, "tcp", target)
	if err != nil {
		return nil, err
	}
	return r.secureStream(c, false)
}

// stealthWSConn adapts a gorilla/websocket connection to net.Conn for revCarrier.
type stealthWSConn struct {
	c         *websocket.Conn
	ctx       context.Context
	r         io.Reader
	wmu       sync.Mutex
	closeOnce sync.Once
}

func (r *revCarrier) newWSConn(c *websocket.Conn) *stealthWSConn {
	if r.cfg.streamTLS {
		c.SetReadLimit(64 << 10)
	} else {
		c.SetReadLimit(1 << 20)
	}
	return &stealthWSConn{c: c, ctx: r.ctx}
}

func (w *stealthWSConn) Read(p []byte) (int, error) {
	for {
		if w.r == nil {
			typ, rd, err := w.c.NextReader()
			if err != nil {
				if websocket.IsCloseError(err, websocket.CloseNormalClosure) {
					return 0, io.EOF
				}
				return 0, err
			}
			if typ != websocket.BinaryMessage {
				continue
			}
			w.r = rd
		}
		n, err := w.r.Read(p)
		if err == io.EOF {
			w.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *stealthWSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	if err := w.c.WriteMessage(websocket.BinaryMessage, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *stealthWSConn) Close() error {
	var err error
	w.closeOnce.Do(func() {
		if w.ctx == nil || w.ctx.Err() == nil {
			_ = w.c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(10*time.Millisecond))
		}
		err = w.c.Close()
	})
	return err
}

func (w *stealthWSConn) LocalAddr() net.Addr  { return w.c.LocalAddr() }
func (w *stealthWSConn) RemoteAddr() net.Addr { return w.c.RemoteAddr() }
func (w *stealthWSConn) SetDeadline(t time.Time) error {
	_ = w.c.SetReadDeadline(t)
	return w.SetWriteDeadline(t)
}
func (w *stealthWSConn) SetReadDeadline(t time.Time) error { return w.c.SetReadDeadline(t) }
func (w *stealthWSConn) SetWriteDeadline(t time.Time) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()
	return w.c.SetWriteDeadline(t)
}

func isTransientAcceptErr(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EAGAIN) ||
		errors.Is(err, syscall.EINTR)
}

func (r *revCarrier) serveListener(ln net.Listener, limit int) error {
	defer ln.Close()
	stopClose := context.AfterFunc(r.ctx, func() { _ = ln.Close() })
	defer stopClose()
	// Bound pending-auth sockets separately from established streams.
	pendingSlots := make(chan struct{}, limit)
	attempt := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if isTransientAcceptErr(err) {
				backoff := min(5*time.Millisecond<<min(attempt, 8), time.Second)
				attempt++
				timer := time.NewTimer(backoff)
				select {
				case <-timer.C:
				case <-r.ctx.Done():
					timer.Stop()
					return r.ctx.Err()
				}
				continue
			}
			return fmt.Errorf("reverse carrier accept: %w", err)
		}
		attempt = 0
		select {
		case pendingSlots <- struct{}{}:
			var relOnce sync.Once
			releaseSlot := func() { relOnce.Do(func() { <-pendingSlots }) }
			go func() {
				defer releaseSlot()
				r.serveConnPending(c, nil, nil, releaseSlot)
			}()
		default:
			_ = c.Close()
		}
	}
}

func retryDelay(attempt int) time.Duration {
	base := revDialRetry * time.Duration(1<<min(max(attempt, 0), 4))
	if base > 24*time.Second {
		base = 24 * time.Second
	}
	return base + time.Duration(rand.Int63n(int64(base/4)+1))
}

func waitRetry(ctx context.Context, attempt int) bool {
	timer := time.NewTimer(retryDelay(attempt))
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (r *revCarrier) dialKharej() error {
	target := net.JoinHostPort(r.cfg.remoteIP, fmt.Sprint(r.cfg.port))
	streams := r.streams
	if streams <= 0 {
		streams = revPoolStreams
	}
	log.Printf("%s [%s] dialing %s with %d parallel streams", r.cfg.kind, catalog.ProfileLabel(r.cfg.profile), target, streams)
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			attempt := 0
			for r.ctx.Err() == nil {
				c, err := r.dialStream(target)
				if err != nil {
					if !waitRetry(r.ctx, attempt) {
						return
					}
					attempt++
					continue
				}
				// Authenticate immediately with an encrypted handshake carrying the stream ID.
				tx, rx, err := r.openStream(c)
				if err != nil {
					_ = c.Close()
					if !waitRetry(r.ctx, attempt) {
						return
					}
					attempt++
					continue
				}
				attempt = 0
				r.serveConn(c, tx, rx)
				log.Printf("%s stream to %s closed, redialing", r.cfg.kind, target)
				if !waitRetry(r.ctx, attempt) {
					return
				}
			}
		}()
	}
	wg.Wait()
	return r.ctx.Err()
}

// flowHash returns a hash of the innermost IP flow in pkt so all packets of one inner
// connection ride the same stream. It looks through the encapsulations the carrier
// transports (IPIP, 6in4, GRE/GRETAP, VXLAN/Geneve over UDP) up to three levels deep.
// An incomplete inner header keeps the hash of the last valid outer flow.
func flowHash(pkt []byte) uint32 {
	var addrs, ports []byte
	var proto byte
scan:
	for p, depth := pkt, 0; depth < 4 && len(p) >= 20; depth++ {
		var rest []byte
		switch p[0] >> 4 {
		case 4:
			ihl := int(p[0]&0x0f) * 4
			if ihl < 20 || len(p) < ihl {
				break scan
			}
			proto, addrs, rest = p[9], p[12:20], p[ihl:]
			if binary.BigEndian.Uint16(p[6:8])&0x3fff != 0 { // all fragments, including MF on the first: no ports
				rest = nil
			}
		case 6:
			if len(p) < 40 {
				break scan
			}
			proto, addrs, rest = p[6], p[8:40], p[40:]
		default:
			break scan
		}
		ports = nil
		switch proto {
		case 4, 41: // IPIP, 6in4/IP6IP6
			p = rest
			continue
		case 47: // GRE
			p = greInner(rest)
			continue
		case 6, 17, 132:
			if len(rest) < 4 {
				break scan
			}
			ports = rest[:4]
			if proto == 17 && len(rest) >= 8+8 {
				port := binary.BigEndian.Uint16(rest[2:4])
				switch port {
				case 4789, 8472: // VXLAN
					p = etherInner(rest[16:])
					continue
				case 6081: // Geneve (8B base header + variable options)
					optLen := int(rest[8]&0x3f) * 4
					off := 16 + optLen
					if len(rest) < off {
						break scan
					}
					switch binary.BigEndian.Uint16(rest[10:12]) {
					case 0x0800, 0x86dd:
						p = rest[off:]
					default:
						p = etherInner(rest[off:])
					}
					continue
				}
			}
		}
		break
	}
	const prime = 16777619
	h := uint32(2166136261)
	if addrs == nil {
		return h
	}
	// Both address families have a multiple of four address bytes. Unroll
	// these short fixed-width fields to keep ordinary IPv4 packets cheap.
	mix4 := func(h uint32, b []byte) uint32 {
		_ = b[3]
		h = (h ^ uint32(b[0])) * prime
		h = (h ^ uint32(b[1])) * prime
		h = (h ^ uint32(b[2])) * prime
		return (h ^ uint32(b[3])) * prime
	}
	for len(addrs) >= 4 {
		h = mix4(h, addrs)
		addrs = addrs[4:]
	}
	h = (h ^ uint32(proto)) * prime
	if ports != nil {
		h = mix4(h, ports)
	}
	return h
}

func greInner(g []byte) []byte {
	if len(g) < 4 {
		return nil
	}
	flags := g[0]
	off := 4
	for _, bit := range []byte{0x80, 0x20, 0x10} { // checksum, key, sequence
		if flags&bit != 0 {
			off += 4
		}
	}
	if len(g) < off {
		return nil
	}
	switch binary.BigEndian.Uint16(g[2:4]) {
	case 0x0800, 0x86dd:
		return g[off:]
	case 0x6558: // transparent ethernet (gretap / EoIP-style)
		return etherInner(g[off:])
	}
	return nil
}

func etherInner(e []byte) []byte {
	if len(e) < 14 {
		return nil
	}
	off, et := 14, binary.BigEndian.Uint16(e[12:14])
	if et == 0x8100 && len(e) >= 18 {
		off, et = 18, binary.BigEndian.Uint16(e[16:18])
	}
	if et != 0x0800 && et != 0x86dd {
		return nil
	}
	return e[off:]
}
