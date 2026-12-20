package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const defaultCloudRelayCapBytes uint64 = 80 * 1024 * 1024 * 1024 // 80 GiB free-tier safety ceiling

// BudgetShield persists monthly CloudRelay transfer usage to protect free cloud quotas (e.g. 80 GiB/mo).
type BudgetShield struct {
	mu        sync.Mutex
	path      string
	month     string
	usedBytes uint64
	capBytes  uint64
	dirtyCnt  int
}

type budgetDiskState struct {
	Month     string `json:"month"`
	UsedBytes uint64 `json:"usedBytes"`
	CapBytes  uint64 `json:"capBytes"`
}

// NewBudgetShield loads or initializes persistent monthly transfer tracking under dataDir.
func NewBudgetShield(dataDir string, capGB int) *BudgetShield {
	capBytes := defaultCloudRelayCapBytes
	if capGB > 0 {
		capBytes = uint64(capGB) * 1024 * 1024 * 1024
	}
	var p string
	if strings.TrimSpace(dataDir) != "" {
		p = filepath.Join(dataDir, "relay_budget.json")
	}
	curMonth := time.Now().UTC().Format("2006-01")
	bs := &BudgetShield{
		path:     p,
		month:    curMonth,
		capBytes: capBytes,
	}
	bs.load()
	return bs
}

func (b *BudgetShield) load() {
	if b.path == "" {
		return
	}
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return
	}
	var st budgetDiskState
	if json.Unmarshal(raw, &st) == nil && st.Month == b.month {
		b.usedBytes = st.UsedBytes
	}
}

func (b *BudgetShield) saveLocked() {
	if b.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(b.path), 0o755)
	raw, err := json.Marshal(budgetDiskState{
		Month:     b.month,
		UsedBytes: b.usedBytes,
		CapBytes:  b.capBytes,
	})
	if err == nil {
		_ = os.WriteFile(b.path, raw, 0o600)
	}
}

func (b *BudgetShield) CheckAllowed(now time.Time) bool {
	if b == nil {
		return true
	}
	curMonth := now.UTC().Format("2006-01")
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.month != curMonth {
		b.month = curMonth
		b.usedBytes = 0
		b.saveLocked()
	}
	return b.usedBytes < b.capBytes
}

func (b *BudgetShield) AddBytes(n uint64, now time.Time) {
	if b == nil || n == 0 {
		return
	}
	curMonth := now.UTC().Format("2006-01")
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.month != curMonth {
		b.month = curMonth
		b.usedBytes = 0
	}
	b.usedBytes += n
	b.dirtyCnt++
	if b.dirtyCnt >= 8 {
		b.dirtyCnt = 0
		b.saveLocked()
	}
}

func (b *BudgetShield) Status() (usedBytes, capBytes uint64, exceeded bool) {
	if b == nil {
		return 0, defaultCloudRelayCapBytes, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.usedBytes, b.capBytes, b.usedBytes >= b.capBytes
}

func (b *BudgetShield) Flush() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.saveLocked()
	b.mu.Unlock()
}

// CloudRelayConfig configures a personal 0 RUB cloud relay (Cloud.ru / Yandex Cloud / CDN Worker)
// supporting uTLS Chrome + GhostSNI whitelist rotation, HMAC-SHA256 replay protection,
// WebSocket + POST/SSE fallback, BudgetShield, and BurstReshape framing.
type CloudRelayConfig struct {
	BaseURL       string
	Secret        string
	GhostSNIs     []string // optional whitelist SNI fronting candidates (e.g. vk.com, yandex.ru)
	MonthlyCapGB  int
	DataDir       string
	AntiAI        *AntiAIPaddingMachine
	AllowInsecure bool
}

// CloudRelaySlot implements TransportSlot over CloudRelay with WS + SSE split fallback.
type CloudRelaySlot struct {
	id         uint64
	cfg        CloudRelayConfig
	host       string
	hostHeader string
	useTLS     bool
	dialAddr   string
	basePath   string
	ghostIdx   atomic.Uint32
	budget     *BudgetShield

	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	alive     atomic.Bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

func NewCloudRelaySlot(cfg CloudRelayConfig) (*CloudRelaySlot, error) {
	rawURL := strings.TrimSpace(cfg.BaseURL)
	if rawURL == "" {
		return nil, errors.New("cloudrelay: empty base URL")
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("cloudrelay: invalid base URL")
	}
	if strings.TrimSpace(cfg.Secret) == "" {
		return nil, errors.New("cloudrelay: empty HMAC secret")
	}
	useTLS := u.Scheme == "https" || u.Scheme == "wss"
	h, port, perr := net.SplitHostPort(u.Host)
	if perr != nil {
		h = u.Host
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	slot := &CloudRelaySlot{
		id:         NextSlotID(),
		cfg:        cfg,
		host:       h,
		hostHeader: u.Host,
		useTLS:     useTLS,
		dialAddr:   net.JoinHostPort(h, port),
		basePath:   strings.TrimSuffix(u.Path, "/"),
		budget:     NewBudgetShield(cfg.DataDir, cfg.MonthlyCapGB),
		doneCh:     make(chan struct{}),
	}
	slot.alive.Store(true)
	return slot, nil
}

func (s *CloudRelaySlot) ID() uint64            { return s.id }
func (s *CloudRelaySlot) MTU() int              { return 1400 }
func (s *CloudRelaySlot) ProtocolBadge() string { return "cloudrelay" }
func (s *CloudRelaySlot) TransportKind() string { return "cloudrelay" }
func (s *CloudRelaySlot) Endpoint() string      { return s.dialAddr }
func (s *CloudRelaySlot) Stats() (uint64, uint64) {
	return s.txBytes.Load(), s.rxBytes.Load()
}
func (s *CloudRelaySlot) Alive() bool          { return s.alive.Load() }
func (s *CloudRelaySlot) Done() <-chan struct{} { return s.doneCh }
func (s *CloudRelaySlot) BudgetStatus() (used, capB uint64, exceeded bool) {
	return s.budget.Status()
}

func (s *CloudRelaySlot) nextTLSServerName() string {
	if len(s.cfg.GhostSNIs) > 0 {
		idx := int(s.ghostIdx.Add(1)-1) % len(s.cfg.GhostSNIs)
		if cand := strings.TrimSpace(s.cfg.GhostSNIs[idx]); cand != "" {
			return cand
		}
	}
	return s.host
}

func (s *CloudRelaySlot) signHeaders(target string) (tsStr, nonce, sig string) {
	tsStr = strconv.FormatInt(time.Now().Unix(), 10)
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce = hex.EncodeToString(nb[:])
	mac := hmac.New(sha256.New, []byte(s.cfg.Secret))
	_, _ = io.WriteString(mac, tsStr+":"+nonce+":"+target)
	sig = hex.EncodeToString(mac.Sum(nil))
	return tsStr, nonce, sig
}

func (s *CloudRelaySlot) dialRawTransport(ctx context.Context) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", s.dialAddr)
	if err != nil {
		return nil, err
	}
	if !s.useTLS {
		return raw, nil
	}
	uc, err := dialUTLSWithALPN(raw, &utls.Config{
		ServerName:         s.nextTLSServerName(),
		InsecureSkipVerify: s.cfg.AllowInsecure || len(s.cfg.GhostSNIs) > 0,
	}, utls.HelloChrome_Auto, []string{"http/1.1"})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return uc, nil
}

func (s *CloudRelaySlot) dialWS(ctx context.Context, targetAddr string) (net.Conn, bool, error) {
	conn, err := s.dialRawTransport(ctx)
	if err != nil {
		return nil, false, err
	}
	var keyB [16]byte
	_, _ = rand.Read(keyB[:])
	wsKey := base64.StdEncoding.EncodeToString(keyB[:])
	tsStr, nonce, sig := s.signHeaders(targetAddr)
	req := fmt.Sprintf(
		"GET %s/ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-RG-Ts: %s\r\nX-RG-Nonce: %s\r\nX-RG-Sig: %s\r\nX-RG-Target: %s\r\n\r\n",
		s.basePath, s.hostHeader, wsKey, tsStr, nonce, sig, targetAddr,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		return nil, false, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, resp.StatusCode == http.StatusUpgradeRequired || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotImplemented || resp.StatusCode == http.StatusBadRequest, fmt.Errorf("cloudrelay ws upgrade status %d", resp.StatusCode)
	}
	var out net.Conn = newWSStreamConn(conn, br)
	if s.cfg.AntiAI != nil && s.cfg.AntiAI.Active() {
		out = NewBurstReshapeConn(out, s.cfg.AntiAI)
	}
	return out, false, nil
}

func (s *CloudRelaySlot) dialSSESplit(ctx context.Context, targetAddr string) (net.Conn, error) {
	var sidRaw [12]byte
	_, _ = rand.Read(sidRaw[:])
	sid := hex.EncodeToString(sidRaw[:])

	scheme := "http"
	if s.useTLS {
		scheme = "https"
	}
	hc := &http.Client{
		Transport: &http.Transport{
			ResponseHeaderTimeout: 6 * time.Second,
			DialTLSContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
				return s.dialRawTransport(dCtx)
			},
			DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 5 * time.Second}
				return d.DialContext(dCtx, network, s.dialAddr)
			},
		},
	}

	// Tie the long-lived SSE stream to ctxSess rather than dial ctx, so expiring a short
	// DialContext deadline after headers arrive does not tear down active sessions.
	ctxSess, cancelSess := context.WithCancel(context.Background())
	stopDialCancel := func() bool { return false }
	if ctx != nil {
		stopDialCancel = context.AfterFunc(ctx, cancelSess)
	}

	sseURL := fmt.Sprintf("%s://%s%s/sse?sid=%s", scheme, s.hostHeader, s.basePath, sid)
	req, err := http.NewRequestWithContext(ctxSess, http.MethodGet, sseURL, nil)
	if err != nil {
		stopDialCancel()
		cancelSess()
		hc.CloseIdleConnections()
		return nil, err
	}
	tsStr, nonce, sig := s.signHeaders(targetAddr)
	req.Header.Set("X-RG-Ts", tsStr)
	req.Header.Set("X-RG-Nonce", nonce)
	req.Header.Set("X-RG-Sig", sig)
	req.Header.Set("X-RG-Target", targetAddr)

	resp, err := hc.Do(req)
	stopDialCancel()
	if err != nil {
		cancelSess()
		hc.CloseIdleConnections()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancelSess()
		hc.CloseIdleConnections()
		return nil, fmt.Errorf("cloudrelay sse status %d", resp.StatusCode)
	}

	txURL := fmt.Sprintf("%s://%s%s/tx?sid=%s", scheme, s.hostHeader, s.basePath, sid)
	cliPipe, srvPipe := net.Pipe()

	go func() {
		defer resp.Body.Close()
		defer srvPipe.Close()
		defer cancelSess()
		defer hc.CloseIdleConnections()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 4096), 512*1024)
		for sc.Scan() {
			line := sc.Text()
			if !strings.HasPrefix(line, "data: ") {
				continue
			}
			chunk, derr := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "data: "))
			if derr != nil || len(chunk) == 0 {
				continue
			}
			if _, werr := srvPipe.Write(chunk); werr != nil {
				return
			}
		}
	}()

	go func() {
		defer cancelSess()
		defer srvPipe.Close()
		buf := make([]byte, 32*1024)
		for {
			if ctxSess.Err() != nil {
				return
			}
			n, rerr := srvPipe.Read(buf)
			if n > 0 {
				pTs, pNonce, pSig := s.signHeaders(targetAddr)
				postCtx, postCancel := context.WithTimeout(ctxSess, 15*time.Second)
				pReq, perr := http.NewRequestWithContext(postCtx, http.MethodPost, txURL, bytes.NewReader(buf[:n]))
				if perr != nil {
					postCancel()
					return
				}
				pReq.Header.Set("Content-Type", "application/octet-stream")
				pReq.Header.Set("X-RG-Ts", pTs)
				pReq.Header.Set("X-RG-Nonce", pNonce)
				pReq.Header.Set("X-RG-Sig", pSig)
				pReq.Header.Set("X-RG-Target", targetAddr)
				pResp, perr := hc.Do(pReq)
				postCancel()
				if perr != nil {
					return
				}
				_ = pResp.Body.Close()
				if pResp.StatusCode >= 400 {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	return cliPipe, nil
}

func (s *CloudRelaySlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !s.alive.Load() {
		return nil, net.ErrClosed
	}
	if !s.budget.CheckAllowed(time.Now()) {
		return nil, errors.New("cloudrelay: monthly BudgetShield quota reached")
	}
	conn, trySSE, err := s.dialWS(ctx, address)
	if err != nil && trySSE {
		conn, err = s.dialSSESplit(ctx, address)
	}
	if err != nil {
		return nil, err
	}
	return &budgetTrackedConn{
		Conn:   conn,
		tx:     &s.txBytes,
		rx:     &s.rxBytes,
		budget: s.budget,
	}, nil
}

type budgetTrackedConn struct {
	net.Conn
	tx     *atomic.Uint64
	rx     *atomic.Uint64
	budget *BudgetShield
}

func (c *budgetTrackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.rx != nil {
			c.rx.Add(uint64(n))
		}
		if c.budget != nil {
			c.budget.AddBytes(uint64(n), time.Now())
		}
	}
	return n, err
}

func (c *budgetTrackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if c.tx != nil {
			c.tx.Add(uint64(n))
		}
		if c.budget != nil {
			c.budget.AddBytes(uint64(n), time.Now())
		}
	}
	return n, err
}

func (s *CloudRelaySlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	return lookupHostOverTunnelTCP(ctx, s.DialContext, host)
}

func (s *CloudRelaySlot) LookupIPv4Cached(string) ([4]byte, bool) {
	return [4]byte{}, false
}

func (s *CloudRelaySlot) ProbeHealth(ctx context.Context, _ []netip.Addr) (int, error) {
	if !s.alive.Load() {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	c, err := s.dialRawTransport(ctx)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	req := fmt.Sprintf("GET %s/health HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", s.basePath, s.hostHeader)
	_ = c.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(c, req); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("cloudrelay health status %d", resp.StatusCode)
	}
	return int(time.Since(t0).Milliseconds()), nil
}

func (s *CloudRelaySlot) Close() error {
	s.closeOnce.Do(func() {
		s.alive.Store(false)
		if s.budget != nil {
			s.budget.Flush()
		}
		close(s.doneCh)
	})
	return nil
}
