package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// RelayServer implements ResiGate's zero-cost HTTPS/WebSocket/SSE bypass relay with HMAC auth,
// strict anti-SSRF destination filtering, and replay protection.
type RelayServer struct {
	Secret        string
	IndexPath     string
	MaxActive     int64
	AllowLoopback bool // reserved ONLY for unit tests!

	activeConns atomic.Int64

	nonceMu sync.Mutex
	nonces  map[string]int64

	sessMu   sync.Mutex
	sessions map[string]*sseSession
}

type sseSession struct {
	target string
	up     net.Conn
	close  func()
}

func NewRelayServer(secret, indexPath string, maxActive int64) *RelayServer {
	if maxActive <= 0 {
		maxActive = 128
	}
	return &RelayServer{
		Secret:    secret,
		IndexPath: indexPath,
		MaxActive: maxActive,
		nonces:    make(map[string]int64, 512),
		sessions:  make(map[string]*sseSession, 128),
	}
}

func ComputeHMACSignature(secret, tsStr, nonce, target string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = io.WriteString(mac, tsStr)
	_, _ = io.WriteString(mac, ":")
	_, _ = io.WriteString(mac, nonce)
	_, _ = io.WriteString(mac, ":")
	_, _ = io.WriteString(mac, target)
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *RelayServer) verifyAuth(r *http.Request, target string) (int, string) {
	if strings.TrimSpace(s.Secret) == "" {
		return http.StatusInternalServerError, "relay secret unconfigured"
	}
	tsStr := strings.TrimSpace(r.Header.Get("X-RG-Ts"))
	nonce := strings.TrimSpace(r.Header.Get("X-RG-Nonce"))
	sigHex := strings.TrimSpace(r.Header.Get("X-RG-Sig"))
	if tsStr == "" || nonce == "" || sigHex == "" || len(nonce) > 64 {
		return http.StatusUnauthorized, "missing auth headers"
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return http.StatusUnauthorized, "invalid timestamp"
	}
	now := time.Now().Unix()
	if now-ts > 30 || ts-now > 30 {
		return http.StatusUnauthorized, "expired timestamp"
	}
	expected := ComputeHMACSignature(s.Secret, tsStr, nonce, target)
	gotBytes, err := hex.DecodeString(sigHex)
	wantBytes, _ := hex.DecodeString(expected)
	if err != nil || !hmac.Equal(gotBytes, wantBytes) {
		return http.StatusUnauthorized, "invalid signature"
	}

	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	if len(s.nonces) > 2048 {
		for k, exp := range s.nonces {
			if exp < now {
				delete(s.nonces, k)
			}
		}
		if len(s.nonces) > 2048 {
			clear(s.nonces)
		}
	}
	if exp, seen := s.nonces[nonce]; seen && exp >= now {
		return http.StatusUnauthorized, "replayed nonce"
	}
	s.nonces[nonce] = now + 60
	return http.StatusOK, ""
}

func isPublicGlobalAddr(addr netip.Addr, allowLoopback bool) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsPrivate() {
		if allowLoopback && addr.IsLoopback() {
			return true
		}
		return false
	}
	if addr.IsLoopback() {
		return allowLoopback
	}
	// Reject RFC 6598 CG-NAT (100.64.0.0/10) and benchmark ranges (198.18.0.0/15).
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return false
		}
		if b[0] == 198 && (b[1] == 18 || b[1] == 19) {
			return false
		}
	}
	return true
}

func (s *RelayServer) validateAndDialTarget(ctx context.Context, target string) (net.Conn, error, int) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host == "" {
		return nil, errors.New("invalid target host:port"), http.StatusBadRequest
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, errors.New("invalid target port"), http.StatusBadRequest
	}
	lowHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if lowHost == "localhost" && !s.AllowLoopback {
		return nil, errors.New("ssrf blocked localhost"), http.StatusForbidden
	}

	var dialIP string
	if ip, perr := netip.ParseAddr(lowHost); perr == nil {
		if !isPublicGlobalAddr(ip, s.AllowLoopback) {
			return nil, errors.New("ssrf blocked non-public IP"), http.StatusForbidden
		}
		dialIP = ip.Unmap().String()
	} else {
		rCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		ips, lerr := net.DefaultResolver.LookupIPAddr(rCtx, lowHost)
		cancel()
		if lerr != nil || len(ips) == 0 {
			return nil, errors.New("target dns resolve failed"), http.StatusBadGateway
		}
		for _, ipRes := range ips {
			if a, ok := netip.AddrFromSlice(ipRes.IP); ok && isPublicGlobalAddr(a, s.AllowLoopback) {
				dialIP = a.Unmap().String()
				break
			}
		}
		if dialIP == "" {
			return nil, errors.New("ssrf blocked resolved non-public IP"), http.StatusForbidden
		}
	}

	d := net.Dialer{Timeout: 6 * time.Second, KeepAlive: 20 * time.Second}
	up, derr := d.DialContext(ctx, "tcp", net.JoinHostPort(dialIP, strconv.Itoa(port)))
	if derr != nil {
		return nil, derr, http.StatusBadGateway
	}
	return up, nil, http.StatusOK
}

func (s *RelayServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":          true,
			"service":     "resigate-cloudrelay",
			"activeConns": s.activeConns.Load(),
		})
	})
	mux.HandleFunc("/index", s.handleIndex)
	mux.HandleFunc("/ws", s.handleWS)
	mux.HandleFunc("/sse", s.handleSSE)
	mux.HandleFunc("/tx", s.handleTX)
	return mux
}

func (s *RelayServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.TrimSpace(s.IndexPath) == "" {
		http.Error(w, "index disabled", http.StatusNotFound)
		return
	}
	raw, err := os.ReadFile(s.IndexPath)
	if err != nil {
		http.Error(w, "index unavailable", http.StatusNotFound)
		return
	}
	if strings.HasSuffix(s.IndexPath, ".gz") {
		w.Header().Set("Content-Type", "application/gzip")
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *RelayServer) handleWS(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.Header.Get("X-RG-Target"))
	if code, msg := s.verifyAuth(r, target); code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "websocket upgrade required", http.StatusUpgradeRequired)
		return
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return
	}
	cur := s.activeConns.Add(1)
	defer s.activeConns.Add(-1)
	if cur > s.MaxActive {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}

	up, err, code := s.validateAndDialTarget(r.Context(), target)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	cliConn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer cliConn.Close()

	h := sha1.Sum([]byte(wsKey + wsGUID))
	accept := base64.StdEncoding.EncodeToString(h[:])
	respHdr := fmt.Sprintf(
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		accept,
	)
	if _, err := cliConn.Write([]byte(respHdr)); err != nil {
		return
	}

	wsConn := newServerWSConn(cliConn, brw.Reader)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, wsConn)
		if tc, ok := up.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(wsConn, up)
		_ = cliConn.Close()
	}()
	wg.Wait()
}

func (s *RelayServer) handleSSE(w http.ResponseWriter, r *http.Request) {
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	target := strings.TrimSpace(r.Header.Get("X-RG-Target"))
	if sid == "" || len(sid) > 64 {
		http.Error(w, "missing sid", http.StatusBadRequest)
		return
	}
	if code, msg := s.verifyAuth(r, target); code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	cur := s.activeConns.Add(1)
	defer s.activeConns.Add(-1)
	if cur > s.MaxActive {
		http.Error(w, "server busy", http.StatusServiceUnavailable)
		return
	}
	up, err, code := s.validateAndDialTarget(r.Context(), target)
	if err != nil {
		http.Error(w, err.Error(), code)
		return
	}

	closed := make(chan struct{})
	var closeOnce sync.Once
	sess := &sseSession{
		target: target,
		up:     up,
		close: func() {
			closeOnce.Do(func() {
				close(closed)
				_ = up.Close()
			})
		},
	}
	s.sessMu.Lock()
	if old := s.sessions[sid]; old != nil {
		old.close()
	}
	s.sessions[sid] = sess
	s.sessMu.Unlock()

	defer func() {
		sess.close()
		s.sessMu.Lock()
		if s.sessions[sid] == sess {
			delete(s.sessions, sid)
		}
		s.sessMu.Unlock()
	}()

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, ": ready\n\n")
	flusher.Flush()

	buf := make([]byte, 32*1024)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-closed:
			return
		default:
		}
		_ = up.SetReadDeadline(time.Now().Add(45 * time.Second))
		n, rerr := up.Read(buf)
		if n > 0 {
			enc := base64.StdEncoding.EncodeToString(buf[:n])
			if _, werr := fmt.Fprintf(w, "data: %s\n\n", enc); werr != nil {
				return
			}
			flusher.Flush()
		}
		if rerr != nil {
			if ne, isNet := rerr.(net.Error); isNet && ne.Timeout() {
				if _, werr := io.WriteString(w, ": ka\n\n"); werr != nil {
					return
				}
				flusher.Flush()
				continue
			}
			return
		}
	}
}

func (s *RelayServer) handleTX(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sid := strings.TrimSpace(r.URL.Query().Get("sid"))
	target := strings.TrimSpace(r.Header.Get("X-RG-Target"))
	if code, msg := s.verifyAuth(r, target); code != http.StatusOK {
		http.Error(w, msg, code)
		return
	}
	s.sessMu.Lock()
	sess := s.sessions[sid]
	s.sessMu.Unlock()
	if sess == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if len(body) > 0 {
		if _, werr := sess.up.Write(body); werr != nil {
			http.Error(w, "upstream write failed", http.StatusBadGateway)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

type serverWSConn struct {
	net.Conn
	br      *bufio.Reader
	rmu     sync.Mutex
	wmu     sync.Mutex
	pending []byte
}

func newServerWSConn(c net.Conn, br *bufio.Reader) *serverWSConn {
	if br == nil {
		br = bufio.NewReader(c)
	}
	return &serverWSConn{Conn: c, br: br}
}

func (w *serverWSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.wmu.Lock()
	defer w.wmu.Unlock()
	var hdr [10]byte
	hdr[0] = 0x82
	n := len(p)
	off := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		off = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		off = 10
	}
	frame := make([]byte, off+n)
	copy(frame[:off], hdr[:off])
	copy(frame[off:], p)
	if _, err := w.Conn.Write(frame); err != nil {
		return 0, err
	}
	return n, nil
}

func (w *serverWSConn) Read(p []byte) (int, error) {
	w.rmu.Lock()
	defer w.rmu.Unlock()
	for len(w.pending) == 0 {
		var h [2]byte
		if _, err := io.ReadFull(w.br, h[:]); err != nil {
			return 0, err
		}
		opcode := h[0] & 0x0F
		masked := h[1]&0x80 != 0
		pLen := uint64(h[1] & 0x7F)
		switch pLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			pLen = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, err
			}
			pLen = binary.BigEndian.Uint64(ext[:])
		}
		if pLen > 8*1024*1024 {
			return 0, errors.New("ws frame too large")
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, err
			}
		}
		buf := make([]byte, int(pLen))
		if pLen > 0 {
			if _, err := io.ReadFull(w.br, buf); err != nil {
				return 0, err
			}
			if masked {
				for i := range buf {
					buf[i] ^= maskKey[i%4]
				}
			}
		}
		if opcode == 0x8 {
			return 0, io.EOF
		}
		if opcode == 0x9 {
			w.wmu.Lock()
			pong := make([]byte, 2+len(buf))
			pong[0] = 0x8A
			if len(buf) <= 125 {
				pong[1] = byte(len(buf))
				copy(pong[2:], buf)
				_, _ = w.Conn.Write(pong)
			}
			w.wmu.Unlock()
			continue
		}
		if opcode == 0xA {
			continue
		}
		w.pending = buf
	}
	n := copy(p, w.pending)
	w.pending = w.pending[n:]
	return n, nil
}

func main() {
	listenAddr := flag.String("listen", ":8443", "listen address")
	secret := flag.String("secret", "", "HMAC shared secret (or RELAY_SECRET env)")
	indexPath := flag.String("index-file", "", "optional signed index file path for GET /index")
	maxActive := flag.Int64("max-conns", 128, "maximum concurrent active sessions")
	flag.Parse()

	sec := strings.TrimSpace(*secret)
	if sec == "" {
		sec = strings.TrimSpace(os.Getenv("RELAY_SECRET"))
	}
	if sec == "" {
		log.Fatal("cloudrelay: --secret or RELAY_SECRET must be configured")
	}
	idx := strings.TrimSpace(*indexPath)
	if idx == "" {
		idx = strings.TrimSpace(os.Getenv("INDEX_PATH"))
	}
	addr := strings.TrimSpace(*listenAddr)
	if envAddr := strings.TrimSpace(os.Getenv("LISTEN_ADDR")); envAddr != "" {
		addr = envAddr
	}

	srv := NewRelayServer(sec, idx, *maxActive)
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 8 * time.Second,
	}
	log.Printf("ResiGate cloudrelay listening on %s", addr)
	log.Fatal(httpSrv.ListenAndServe())
}
