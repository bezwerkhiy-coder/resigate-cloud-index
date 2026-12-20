package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signedHeaders(secret, target string, tsOffset int64, nonce string) http.Header {
	ts := fmt.Sprintf("%d", time.Now().Unix()+tsOffset)
	sig := ComputeHMACSignature(secret, ts, nonce, target)
	h := make(http.Header)
	h.Set("X-RG-Ts", ts)
	h.Set("X-RG-Nonce", nonce)
	h.Set("X-RG-Sig", sig)
	h.Set("X-RG-Target", target)
	return h
}

func TestCloudRelayAuthReplaySSRFAndHealthIndex(t *testing.T) {
	idxPath := filepath.Join(t.TempDir(), "index_v1.json")
	_ = os.WriteFile(idxPath, []byte(`{"version":1}`), 0o600)

	srv := NewRelayServer("super-secret-key", idxPath, 16)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. /health and /index
	resp, err := http.Get(ts.URL + "/health")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/health failed: code=%d err=%v", resp.StatusCode, err)
	}
	resp.Body.Close()

	resp2, err := http.Get(ts.URL + "/index")
	if err != nil || resp2.StatusCode != 200 {
		t.Fatalf("/index failed: code=%d err=%v", resp2.StatusCode, err)
	}
	resp2.Body.Close()

	// 2. SSRF targets MUST be rejected with 403 Forbidden even with valid HMAC!
	for _, bad := range []string{"127.0.0.1:22", "169.254.169.254:80", "10.0.0.5:443", "100.64.0.10:80", "localhost:8080"} {
		req, _ := http.NewRequest("GET", ts.URL+"/ws", nil)
		req.Header = signedHeaders("super-secret-key", bad, 0, "nonce-"+bad)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "websocket")
		req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		req.Header.Set("Sec-WebSocket-Version", "13")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do bad target %s: %v", bad, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for SSRF %s, got %d", bad, r.StatusCode)
		}
	}

	// 3. Expired HMAC -> 401; replayed nonce -> 401!
	reqExp, _ := http.NewRequest("GET", ts.URL+"/sse?sid=s1", nil)
	reqExp.Header = signedHeaders("super-secret-key", "1.1.1.1:443", -45, "old-nonce")
	rExp, err := http.DefaultClient.Do(reqExp)
	if err != nil || rExp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired HMAC, got %v err=%v", rExp, err)
	}
	rExp.Body.Close()

	// Trigger nonce store once with SSE against invalid local IP (wait: auth runs BEFORE ssrf!).
	req1, _ := http.NewRequest("GET", ts.URL+"/sse?sid=s1", nil)
	req1.Header = signedHeaders("super-secret-key", "127.0.0.1:80", 0, "unique-n1")
	r1, _ := http.DefaultClient.Do(req1)
	r1.Body.Close() // accepted auth, failed SSRF -> 403
	req2, _ := http.NewRequest("GET", ts.URL+"/sse?sid=s1", nil)
	req2.Header = signedHeaders("super-secret-key", "127.0.0.1:80", 0, "unique-n1")
	r2, _ := http.DefaultClient.Do(req2)
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed nonce, got %d", r2.StatusCode)
	}
}

func TestCloudRelayWebSocketAndSSERoundTrip(t *testing.T) {
	// Start local echo TCP backend (with AllowLoopback=true on test RelayServer only).
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	srv := NewRelayServer("ws-secret", "", 16)
	srv.AllowLoopback = true
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	relayAddr := strings.TrimPrefix(ts.URL, "http://")
	targetAddr := echoLn.Addr().String()

	// 1. /ws WebSocket bidirectional echo round-trip
	rawConn, err := net.DialTimeout("tcp", relayAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial relay ws: %v", err)
	}
	defer rawConn.Close()
	hdrs := signedHeaders("ws-secret", targetAddr, 0, "ws-n1")
	var key [16]byte
	_, _ = rand.Read(key[:])
	wsKey := base64.StdEncoding.EncodeToString(key[:])
	reqStr := fmt.Sprintf("GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-RG-Ts: %s\r\nX-RG-Nonce: %s\r\nX-RG-Sig: %s\r\nX-RG-Target: %s\r\n\r\n",
		relayAddr, wsKey, hdrs.Get("X-RG-Ts"), hdrs.Get("X-RG-Nonce"), hdrs.Get("X-RG-Sig"), targetAddr)
	if _, err := io.WriteString(rawConn, reqStr); err != nil {
		t.Fatalf("write upgrade: %v", err)
	}
	br := bufio.NewReader(rawConn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 {
		t.Fatalf("ws upgrade failed: resp=%v err=%v", resp, err)
	}
	wantAccept := sha1.Sum([]byte(wsKey + wsGUID))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(wantAccept[:]) {
		t.Fatal("invalid Sec-WebSocket-Accept")
	}

	wsCli := newServerWSConn(rawConn, br)
	payload := []byte("hello-cloudrelay-websocket-frame")
	// Send masked client frame manually since serverWSConn.Write is unmasked server->client, or read via masked frame:
	frame := make([]byte, 2+4+len(payload))
	frame[0] = 0x82
	frame[1] = 0x80 | byte(len(payload))
	mask := [4]byte{1, 2, 3, 4}
	copy(frame[2:6], mask[:])
	for i := range payload {
		frame[6+i] = payload[i] ^ mask[i%4]
	}
	if _, err := rawConn.Write(frame); err != nil {
		t.Fatalf("ws client write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(wsCli, got); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ws echo mismatch: got=%q err=%v", got, err)
	}

	// 2. /sse + /tx split-tunnel round-trip
	sseReq, _ := http.NewRequest("GET", ts.URL+"/sse?sid=s-test-1", nil)
	sseReq.Header = signedHeaders("ws-secret", targetAddr, 0, "sse-n1")
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != 200 {
		t.Fatalf("sse connect failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()

	txReq, _ := http.NewRequest("POST", ts.URL+"/tx?sid=s-test-1", bytes.NewReader([]byte("sse-split-ping")))
	txReq.Header = signedHeaders("ws-secret", targetAddr, 0, "tx-n1")
	txResp, err := http.DefaultClient.Do(txReq)
	if err != nil || txResp.StatusCode != http.StatusNoContent {
		t.Fatalf("tx post failed: resp=%v err=%v", txResp, err)
	}
	txResp.Body.Close()

	sc := bufio.NewScanner(sseResp.Body)
	var sseEcho string
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "data: ") {
			dec, derr := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "data: "))
			if derr == nil {
				sseEcho = string(dec)
				break
			}
		}
	}
	if sseEcho != "sse-split-ping" {
		t.Fatalf("sse echo mismatch: got=%q", sseEcho)
	}
}
