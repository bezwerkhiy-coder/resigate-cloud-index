package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Default Cloudflare WARP MASQUE endpoints (HTTP/3 :443).
var DefaultWarpEndpoints = []string{
	"162.159.198.1:443",
	"162.159.198.2:443",
	"162.159.192.1:443",
}

const (
	warpMASQUESNI        = "consumer-masque.cloudflareclient.com"
	warpRegAPIEndpoint   = "https://api.cloudflareclient.com/v0a2158/reg"
	warpSkipPausePeriod  = 15 * time.Minute
	warpDefaultMTU       = 1280
	warpH3ProbeTimeout   = 1500 * time.Millisecond
	warpH2ProbeTimeout   = 1100 * time.Millisecond
)

// WarpAccount holds Cloudflare MASQUE registration credentials cached locally under DataDir.
type WarpAccount struct {
	DeviceID      string `json:"deviceId"`
	PrivateKeyB64 string `json:"privateKeyB64"`
	PublicKeyB64  string `json:"publicKeyB64"`
	Token         string `json:"token"`
	IPv4          string `json:"ipv4"`
	Endpoint      string `json:"endpoint"`
	CreatedUnix   int64  `json:"createdUnix"`
}

// WarpPathMode represents the probed reachability tier for WARP: HTTP/3, HTTP/2, or skipped.
type WarpPathMode int

const (
	WarpPathSkip WarpPathMode = iota
	WarpPathH3
	WarpPathH2
)

func (m WarpPathMode) String() string {
	switch m {
	case WarpPathH3:
		return "WARP-H3"
	case WarpPathH2:
		return "WARP-H2"
	default:
		return "SKIP"
	}
}

// WarpProbeResult records the bounded <2.5s H3 -> H2 -> Skip reachability verdict.
type WarpProbeResult struct {
	Mode      WarpPathMode
	Endpoint  string
	RTTMs     int
	SkipUntil time.Time
	Reason    string
}

var (
	warpSkipMu    sync.Mutex
	warpSkipUntil time.Time
)

// IsWarpSkipped returns true if a recent probe observed full Cloudflare blockage (15m backoff).
func IsWarpSkipped(now time.Time) bool {
	warpSkipMu.Lock()
	until := warpSkipUntil
	warpSkipMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

// ResetWarpSkipCooldown clears any negative probe backoff (useful on network switch).
func ResetWarpSkipCooldown() {
	warpSkipMu.Lock()
	warpSkipUntil = time.Time{}
	warpSkipMu.Unlock()
}

// LoadOrRegisterWarpAccount reads a cached WARP device from cachePath or registers a fresh P-256
// MASQUE key pair via dialFn (typically routed through an active pool slot when api.cloudflareclient.com is blocked).
func LoadOrRegisterWarpAccount(ctx context.Context, cachePath string, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpAccount, error) {
	if cachePath != "" {
		if raw, err := os.ReadFile(cachePath); err == nil {
			var acc WarpAccount
			if json.Unmarshal(raw, &acc) == nil && acc.DeviceID != "" && acc.PrivateKeyB64 != "" {
				return &acc, nil
			}
		}
	}
	acc, err := RegisterWarpDevice(ctx, dialFn)
	if err != nil {
		return nil, err
	}
	if cachePath != "" {
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
		if b, merr := json.MarshalIndent(acc, "", "  "); merr == nil {
			_ = os.WriteFile(cachePath, b, 0o600)
		}
	}
	return acc, nil
}

// RegisterWarpDevice generates a fresh ECDSA P-256 key pair and invokes Cloudflare client registration.
func RegisterWarpDevice(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpAccount, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(spki)
	privB64 := base64.StdEncoding.EncodeToString(pkcs8)

	payload, _ := json.Marshal(map[string]any{
		"key":       pubB64,
		"install_id": "",
		"fcm_token": "",
		"tos":       time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"type":      "Android",
		"model":     "ResiGate",
		"locale":    "en_US",
	})

	tr := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
	}
	if dialFn != nil {
		tr.DialContext = dialFn
	}
	client := &http.Client{Timeout: 8 * time.Second, Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, warpRegAPIEndpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", "okhttp/4.12.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("warp register failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("warp register status %d", resp.StatusCode)
	}
	var regResp struct {
		ID     string `json:"id"`
		Token  string `json:"token"`
		Config struct {
			Interface struct {
				Addresses struct {
					V4 string `json:"v4"`
				} `json:"addresses"`
			} `json:"interface"`
			Peers []struct {
				Endpoint struct {
					V4 string `json:"v4"`
				} `json:"endpoint"`
			} `json:"peers"`
		} `json:"config"`
	}
	if err := json.Unmarshal(body, &regResp); err != nil {
		return nil, fmt.Errorf("warp register decode: %w", err)
	}
	if regResp.ID == "" {
		return nil, errors.New("warp register returned empty id")
	}
	v4 := regResp.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	ep := DefaultWarpEndpoints[0]
	if len(regResp.Config.Peers) > 0 && regResp.Config.Peers[0].Endpoint.V4 != "" {
		ep = regResp.Config.Peers[0].Endpoint.V4
	}
	return &WarpAccount{
		DeviceID:      regResp.ID,
		PrivateKeyB64: privB64,
		PublicKeyB64:  pubB64,
		Token:         regResp.Token,
		IPv4:          v4,
		Endpoint:      ep,
		CreatedUnix:   time.Now().Unix(),
	}, nil
}

// ProbeWarpPath runs the fast parallel Cloudflare availability test across ALL supplied endpoints
// (default 162.159.198.1:443, 162.159.198.2:443, 162.159.192.1:443):
//   Phase 1 (<=1.5s): race HTTP/3 QUIC across all endpoints concurrently; first winner returns immediately.
//   Phase 2 (<=1.1s): if UDP/QUIC is blocked on every endpoint, race uTLS HTTP/2 across all endpoints concurrently.
//   Phase 3: if all endpoints fail both H3 and H2, set 15-minute cooldown and return detailed WarpPathSkip verdict.
func ProbeWarpPath(
	ctx context.Context,
	endpoints []string,
	probeH3 func(ctx context.Context, endpoint string) error,
	probeH2 func(ctx context.Context, endpoint string) error,
) WarpProbeResult {
	if len(endpoints) == 0 {
		endpoints = DefaultWarpEndpoints
	}
	if probeH3 == nil {
		probeH3 = defaultWarpH3Probe
	}
	if probeH2 == nil {
		probeH2 = defaultWarpH2Probe
	}

	type raceOutcome struct {
		ep    string
		rttMs int
		err   error
	}
	raceAll := func(timeout time.Duration, fn func(context.Context, string) error) (raceOutcome, string) {
		rCtx, rCancel := context.WithTimeout(ctx, timeout)
		defer rCancel()
		ch := make(chan raceOutcome, len(endpoints))
		for _, ep := range endpoints {
			go func(target string) {
				t0 := time.Now()
				err := fn(rCtx, target)
				ch <- raceOutcome{ep: target, rttMs: int(time.Since(t0).Milliseconds()), err: err}
			}(ep)
		}
		var firstErr string
		for i := 0; i < len(endpoints); i++ {
			res := <-ch
			if res.err == nil {
				rCancel()
				return res, ""
			}
			if firstErr == "" {
				firstErr = fmt.Sprintf("%s: %v", res.ep, res.err)
			}
		}
		return raceOutcome{}, firstErr
	}

	// Phase 1: Parallel HTTP/3 (QUIC MASQUE) race across all endpoints.
	if win, _ := raceAll(warpH3ProbeTimeout, probeH3); win.ep != "" {
		ResetWarpSkipCooldown()
		return WarpProbeResult{
			Mode:     WarpPathH3,
			Endpoint: win.ep,
			RTTMs:    win.rttMs,
			Reason:   fmt.Sprintf("MASQUE HTTP/3 доступен (%s, %d мс)", win.ep, win.rttMs),
		}
	}
	if ctx.Err() != nil {
		return WarpProbeResult{
			Mode:     WarpPathSkip,
			Endpoint: endpoints[0],
			Reason:   "проверка WARP отменена",
		}
	}

	// Phase 2: Parallel HTTP/2 TCP fallback race across all endpoints.
	if win, _ := raceAll(warpH2ProbeTimeout, probeH2); win.ep != "" {
		ResetWarpSkipCooldown()
		return WarpProbeResult{
			Mode:     WarpPathH2,
			Endpoint: win.ep,
			RTTMs:    win.rttMs,
			Reason:   fmt.Sprintf("HTTP/2 fallback доступен (%s, %d мс; UDP/QUIC режется)", win.ep, win.rttMs),
		}
	}

	until := time.Now().Add(warpSkipPausePeriod)
	warpSkipMu.Lock()
	warpSkipUntil = until
	warpSkipMu.Unlock()
	return WarpProbeResult{
		Mode:      WarpPathSkip,
		Endpoint:  endpoints[0],
		SkipUntil: until,
		Reason:    fmt.Sprintf("Cloudflare заблокирован на всех %d эндпоинтах (H3 и H2); пауза 15 мин", len(endpoints)),
	}
}

func defaultWarpH3Probe(ctx context.Context, endpoint string) error {
	tlsConf := &tls.Config{
		ServerName:         warpMASQUESNI,
		InsecureSkipVerify: true, // Reachability probe only; live tunnel validates client cert/SNI
		NextProtos:         []string{"h3"},
	}
	conn, err := quic.DialAddr(ctx, endpoint, tlsConf, &quic.Config{
		HandshakeIdleTimeout: warpH3ProbeTimeout,
		EnableDatagrams:      true,
	})
	if err != nil {
		return err
	}
	_ = conn.CloseWithError(0, "probe")
	return nil
}

func defaultWarpH2Probe(ctx context.Context, endpoint string) error {
	d := net.Dialer{Timeout: warpH2ProbeTimeout}
	raw, err := d.DialContext(ctx, "tcp", endpoint)
	if err != nil {
		return err
	}
	defer raw.Close()
	uc := utls.UClient(raw, &utls.Config{
		ServerName:         warpMASQUESNI,
		InsecureSkipVerify: true,
	}, utls.HelloChrome_Auto)
	if err := uc.HandshakeContext(ctx); err != nil {
		return err
	}
	return nil
}

// WarpSlot implements TransportSlot, RawL3Transport (H3 MASQUE), and PowerIdleController
// as a secondary Cloudflare FAST lane slot. Never admitted into StrictClean or Multi-Hop exits.
type WarpSlot struct {
	id        uint64
	endpoint  string
	mode      WarpPathMode
	account   *WarpAccount
	l3        *L3Stack
	quicConn  quic.Connection
	reqStream http3.RequestStream
	h2Conn    *http2.ClientConn
	h2Raw     net.Conn
	mtu       int

	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	powerIdle atomic.Bool
	alive     atomic.Bool
	doneCh    chan struct{}
	wakeCh    chan struct{}
	closeOnce sync.Once

	natMu    sync.RWMutex
	natDemux func([]byte) bool
}

// ConnectWarpSlot dials a WARP/MASQUE FAST slot using probed mode (H3 CONNECT-IP or H2 CONNECT).
func ConnectWarpSlot(ctx context.Context, acc *WarpAccount, probe WarpProbeResult, dnsServers []netip.Addr) (*WarpSlot, error) {
	if probe.Mode == WarpPathSkip {
		return nil, errors.New("warp path blocked/skipped")
	}
	ep := probe.Endpoint
	if ep == "" {
		ep = DefaultWarpEndpoints[0]
	}
	localIP := netip.MustParseAddr("172.16.0.2")
	if acc != nil && acc.IPv4 != "" {
		if parsed, err := netip.ParseAddr(acc.IPv4); err == nil && parsed.Is4() {
			localIP = parsed
		}
	}

	ws := &WarpSlot{
		id:       NextSlotID(),
		endpoint: ep,
		mode:     probe.Mode,
		account:  acc,
		mtu:      warpDefaultMTU,
		doneCh:   make(chan struct{}),
		wakeCh:   make(chan struct{}, 1),
	}
	ws.alive.Store(true)

	if probe.Mode == WarpPathH3 {
		l3, err := NewL3Stack(localIP, dnsServers, warpDefaultMTU)
		if err != nil {
			return nil, err
		}
		ws.l3 = l3
		if err := ws.dialMASQUEH3(ctx); err != nil {
			l3.Close()
			return nil, err
		}
		go ws.h3PumpLoop()
		go ws.idleAwareKeepaliveLoop()
		return ws, nil
	}

	// HTTP/2 CONNECT tunnel fallback via uTLS Chrome + X25519MLKEM768.
	if err := ws.dialH2Fallback(ctx); err != nil {
		return nil, err
	}
	go ws.idleAwareKeepaliveLoop()
	return ws, nil
}

func (w *WarpSlot) dialMASQUEH3(ctx context.Context) error {
	tlsConf := &tls.Config{
		ServerName: warpMASQUESNI,
		NextProtos: []string{"h3"},
	}
	if w.account != nil && w.account.PrivateKeyB64 != "" {
		if der, err := base64.StdEncoding.DecodeString(w.account.PrivateKeyB64); err == nil {
			if keyAny, err := x509.ParsePKCS8PrivateKey(der); err == nil {
				if ec, ok := keyAny.(*ecdsa.PrivateKey); ok {
					// Attach self-signed cert wrapper presenting the registered ECDSA public identity.
					if certDER, cerr := createWarpClientCert(ec); cerr == nil {
						tlsConf.Certificates = []tls.Certificate{{
							Certificate: [][]byte{certDER},
							PrivateKey:  ec,
						}}
					}
				}
			}
		}
	}
	qCfg := &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
		KeepAlivePeriod:      0, // Driven by idleAwareKeepaliveLoop so screen-off LTE never wakes every 15s!
		EnableDatagrams:      true,
	}
	qConn, err := quic.DialAddr(ctx, w.endpoint, tlsConf, qCfg)
	if err != nil {
		return fmt.Errorf("warp h3 dial: %w", err)
	}
	h3Tr := &http3.Transport{
		EnableDatagrams: true,
		QUICConfig:      qCfg,
	}
	cc := h3Tr.NewClientConn(qConn)
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		_ = qConn.CloseWithError(0, "open stream failed")
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+warpMASQUESNI+"/.well-known/masque/ip/*/*/", nil)
	if err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "req err")
		return err
	}
	req.Proto = "connect-ip"
	req.Header.Set("Capsule-Protocol", "?1")
	if err := str.SendRequestHeader(req); err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "send header failed")
		return err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "read resp failed")
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "connect-ip rejected")
		return fmt.Errorf("masque connect-ip status %d", resp.StatusCode)
	}
	w.quicConn = qConn
	w.reqStream = str
	return nil
}

func (w *WarpSlot) dialH2Fallback(ctx context.Context) error {
	d := net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", w.endpoint)
	if err != nil {
		return err
	}
	uc := utls.UClient(raw, &utls.Config{
		ServerName: warpMASQUESNI,
		NextProtos: []string{"h2"},
	}, utls.HelloChrome_Auto)
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return err
	}
	tr2 := &http2.Transport{}
	cc, err := tr2.NewClientConn(uc)
	if err != nil {
		_ = uc.Close()
		return err
	}
	w.h2Raw = uc
	w.h2Conn = cc
	return nil
}

func (w *WarpSlot) h3PumpLoop() {
	defer func() { _ = w.Close() }()
	pumpCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Outbound L3 stack packets -> RFC 9484 Quarter Stream Context ID 0 + IP payload datagram.
	go func() {
		defer cancel()
		var hdrBuf [2]byte
		qLen := len(quicvarint.Append(hdrBuf[:0], 0))
		for w.alive.Load() {
			pkt, ok := w.l3.ReadOutbound(pumpCtx)
			if !ok {
				return
			}
			view := pkt.ToView()
			raw := view.AsSlice()
			dgram := make([]byte, qLen+len(raw))
			copy(dgram[:qLen], hdrBuf[:qLen])
			copy(dgram[qLen:], raw)
			pkt.DecRef()
			if err := w.reqStream.SendDatagram(dgram); err != nil {
				return
			}
			w.txBytes.Add(uint64(len(dgram)))
		}
	}()

	// Inbound H3 Datagrams -> strip Context ID 0 -> L3 NAT demux or gVisor L3 stack.
	for w.alive.Load() {
		dgram, err := w.reqStream.ReceiveDatagram(pumpCtx)
		if err != nil {
			return
		}
		w.rxBytes.Add(uint64(len(dgram)))
		ctxID, n, err := quicvarint.Parse(dgram)
		if err != nil || ctxID != 0 || n >= len(dgram) {
			continue
		}
		payload := dgram[n:]
		w.natMu.RLock()
		demux := w.natDemux
		w.natMu.RUnlock()
		if demux != nil && demux(payload) {
			continue
		}
		w.l3.InjectInbound(payload)
	}
}

func createWarpClientCert(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := x509.Certificate{
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(365 * 24 * time.Hour),
	}
	return x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
}

func (w *WarpSlot) ID() uint64           { return w.id }
func (w *WarpSlot) Endpoint() string     { return w.endpoint }
func (w *WarpSlot) MTU() int             { return w.mtu }
func (w *WarpSlot) ProtocolBadge() string { return w.mode.String() }
func (w *WarpSlot) TransportKind() string { return "warp_masque" }
func (w *WarpSlot) Stats() (uint64, uint64) {
	return w.txBytes.Load(), w.rxBytes.Load()
}
func (w *WarpSlot) Alive() bool         { return w.alive.Load() }
func (w *WarpSlot) Done() <-chan struct{} { return w.doneCh }
func (w *WarpSlot) SetPowerIdle(idle bool) {
	prev := w.powerIdle.Swap(idle)
	if prev && !idle && w.wakeCh != nil {
		select {
		case w.wakeCh <- struct{}{}:
		default:
		}
	}
}

// idleAwareKeepaliveLoop sends lightweight keepalive pings every 25s ONLY while active (!powerIdle)
// and sleeps with ZERO radio wakeups when the phone screen is OFF (powerIdle=true).
func (w *WarpSlot) idleAwareKeepaliveLoop() {
	tm := time.NewTimer(25 * time.Second)
	defer tm.Stop()
	for {
		if w.powerIdle.Load() {
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			select {
			case <-w.doneCh:
				return
			case <-w.wakeCh:
				tm.Reset(25 * time.Second)
				continue
			}
		}
		select {
		case <-w.doneCh:
			return
		case <-w.wakeCh:
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			tm.Reset(25 * time.Second)
		case <-tm.C:
			if !w.powerIdle.Load() && w.alive.Load() {
				if w.h2Conn != nil {
					pCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
					if err := w.h2Conn.Ping(pCtx); err != nil {
						cancel()
						_ = w.Close()
						return
					}
					cancel()
				} else if w.quicConn != nil {
					if w.quicConn.Context().Err() != nil {
						_ = w.Close()
						return
					}
				}
			}
			tm.Reset(25 * time.Second)
		}
	}
}

func (w *WarpSlot) LocalIPv4() [4]byte {
	if w.l3 != nil {
		return w.l3.LocalIPv4()
	}
	return [4]byte{}
}

func (w *WarpSlot) SendRawIP(pkt []byte) bool {
	if !w.alive.Load() || w.reqStream == nil || len(pkt) == 0 {
		return false
	}
	dgram := make([]byte, 1+len(pkt))
	dgram[0] = 0x00 // Context ID 0 (IP payload)
	copy(dgram[1:], pkt)
	if err := w.reqStream.SendDatagram(dgram); err != nil {
		return false
	}
	w.txBytes.Add(uint64(len(dgram)))
	return true
}

func (w *WarpSlot) SetNATDemux(fn func([]byte) bool) {
	w.natMu.Lock()
	w.natDemux = fn
	w.natMu.Unlock()
}

func (w *WarpSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !w.alive.Load() {
		return nil, net.ErrClosed
	}
	if w.l3 != nil {
		return w.l3.DialContext(ctx, network, address)
	}
	if w.h2Conn != nil {
		return dialHTTP2Connect(ctx, w.h2Conn, address)
	}
	return nil, errors.New("warp slot has no active data transport")
}

func (w *WarpSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	if w.l3 != nil {
		return w.l3.LookupHost(ctx, host)
	}
	return lookupHostOverTunnelTCP(ctx, w.DialContext, host)
}

func (w *WarpSlot) LookupIPv4Cached(host string) ([4]byte, bool) {
	if w.l3 != nil {
		return w.l3.LookupIPv4Cached(host)
	}
	return [4]byte{}, false
}

func (w *WarpSlot) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
	if !w.alive.Load() {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	if w.l3 != nil {
		c, err := w.l3.DialContext(ctx, "tcp", "1.1.1.1:443")
		if err != nil {
			return 0, err
		}
		_ = c.Close()
		return int(time.Since(t0).Milliseconds()), nil
	}
	if w.h2Conn != nil {
		if err := w.h2Conn.Ping(ctx); err != nil {
			return 0, err
		}
		return int(time.Since(t0).Milliseconds()), nil
	}
	return 0, errors.New("warp probe unavailable")
}

func (w *WarpSlot) Close() error {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.doneCh)
		if w.reqStream != nil {
			_ = w.reqStream.Close()
		}
		if w.quicConn != nil {
			_ = w.quicConn.CloseWithError(0, "closed")
		}
		if w.h2Raw != nil {
			_ = w.h2Raw.Close()
		}
		if w.l3 != nil {
			w.l3.Close()
		}
	})
	return nil
}

func dialHTTP2Connect(ctx context.Context, cc *http2.ClientConn, targetAddr string) (net.Conn, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+targetAddr, pr)
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	req.Host = targetAddr
	resp, err := cc.RoundTrip(req)
	if err != nil {
		_ = pw.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		_ = pw.Close()
		return nil, fmt.Errorf("h2 connect %d", resp.StatusCode)
	}
	return &rwPipeConn{r: resp.Body, w: pw, addrStr: targetAddr}, nil
}

type rwPipeConn struct {
	r         io.ReadCloser
	w         io.WriteCloser
	addrStr   string
	onClose   func()
	closeOnce sync.Once
}

func (c *rwPipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *rwPipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *rwPipeConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.w.Close()
		err = c.r.Close()
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
func (c *rwPipeConn) LocalAddr() net.Addr                { return stubAddr("127.0.0.1:0") }
func (c *rwPipeConn) RemoteAddr() net.Addr               { return stubAddr(c.addrStr) }
func (c *rwPipeConn) SetDeadline(t time.Time) error      { return nil }
func (c *rwPipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *rwPipeConn) SetWriteDeadline(t time.Time) error { return nil }

type stubAddr string

func (a stubAddr) Network() string { return "tcp" }
func (a stubAddr) String() string  { return string(a) }
