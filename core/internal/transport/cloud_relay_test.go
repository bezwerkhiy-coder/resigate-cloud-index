package transport

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBudgetShieldCapAndRollover(t *testing.T) {
	dir := t.TempDir()
	bs := NewBudgetShield(dir, 1) // 1 GiB
	now := time.Now().UTC()
	if !bs.CheckAllowed(now) {
		t.Fatal("fresh BudgetShield should be allowed")
	}
	bs.AddBytes(1024*1024*1024, now) // hit 1 GiB
	bs.Flush()
	if bs.CheckAllowed(now) {
		t.Fatal("BudgetShield should block after hitting 1 GiB cap")
	}
	used, capB, exceeded := bs.Status()
	if !exceeded || used != capB {
		t.Fatalf("unexpected BudgetShield status: used=%d cap=%d exceeded=%v", used, capB, exceeded)
	}
	// Reload from disk preserves usage in same month, next month resets!
	bs2 := NewBudgetShield(dir, 1)
	if bs2.CheckAllowed(now) {
		t.Fatal("expected persisted cap enforced across reload")
	}
	nextMonth := now.AddDate(0, 1, 0)
	if !bs2.CheckAllowed(nextMonth) {
		t.Fatal("expected BudgetShield reset on month rollover")
	}
}

func TestCloudRelayWebSocketDialBurstReshapeAndLadderAutoPromote(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.URL.Path == "/ws" {
			if r.Header.Get("X-RG-Sig") == "" || r.Header.Get("X-RG-Target") == "" {
				http.Error(w, "unauth", http.StatusUnauthorized)
				return
			}
			hj := w.(http.Hijacker)
			c, brw, _ := hj.Hijack()
			h := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			acc := base64.StdEncoding.EncodeToString(h[:])
			_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", acc)
			ws := newWSStreamConn(c, brw.Reader)
			buf := make([]byte, 4096)
			for {
				n, err := ws.Read(buf)
				if n > 0 {
					_, _ = ws.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	antiAI := NewAntiAIPaddingMachine(true)
	slot, err := NewCloudRelaySlot(CloudRelayConfig{
		BaseURL:      strings.Replace(ts.URL, "http://", "ws://", 1),
		Secret:       "test-secret",
		GhostSNIs:    []string{"yandex.ru", "vk.com"},
		MonthlyCapGB: 80,
		DataDir:      t.TempDir(),
		AntiAI:       antiAI,
	})
	if err != nil {
		t.Fatalf("NewCloudRelaySlot failed: %v", err)
	}
	defer slot.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	rtt, err := slot.ProbeHealth(ctx, nil)
	if err != nil || rtt < 0 {
		t.Fatalf("CloudRelay ProbeHealth failed: rtt=%d err=%v", rtt, err)
	}

	conn, err := slot.DialContext(ctx, "tcp", "example.com:443")
	if err != nil {
		t.Fatalf("CloudRelay DialContext failed: %v", err)
	}
	defer conn.Close()

	msg := bytes.Repeat([]byte("R"), 600)
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("CloudRelay write failed: %v", err)
	}
	// Note: echo test server echoes raw BurstReshape framing cleanly back!
	buf := make([]byte, len(msg))
	if _, err := ioReadFull(conn, buf); err != nil || !bytes.Equal(buf, msg) {
		t.Fatalf("CloudRelay echo mismatch: err=%v len=%d", err, len(buf))
	}

	// StageWebRTC_SFU strictly gated off on LowRAM TV.
	if _, err := NewWebRTCSFUSlot(WebRTCSFUConfig{TurnServerAddr: "127.0.0.1:3478"}, true); err == nil {
		t.Fatal("expected NewWebRTCSFUSlot rejected on LowRAMMode")
	}
	sfu, err := NewWebRTCSFUSlot(WebRTCSFUConfig{TurnServerAddr: "127.0.0.1:3478"}, false)
	if err != nil {
		t.Fatalf("expected non-LowRAM NewWebRTCSFUSlot succeed, got %v", err)
	}
	_ = sfu.Close()

	// WhitelistLadder TryAutoPromote honors 90s interval and demotes cleanly on recovery.
	lad := NewWhitelistLadder(true)
	lad.Escalate() // StageWarp
	t0 := time.Now()
	if lad.TryAutoPromote(t0, func() bool { return false }) {
		t.Fatal("must not promote when probe fails")
	}
	if lad.TryAutoPromote(t0.Add(30*time.Second), func() bool { return true }) {
		t.Fatal("must throttle TryAutoPromote inside 90s window")
	}
	if !lad.TryAutoPromote(t0.Add(95*time.Second), func() bool { return true }) || lad.Stage() != StageNormal {
		t.Fatal("expected TryAutoPromote return StageNormal after >=90s")
	}
	_ = net.ErrClosed
}

func TestCloudRelaySSEOutlivesDialContext(t *testing.T) {
	sseReady := make(chan struct{})
	sseDone := make(chan struct{})
	txCh := make(chan []byte, 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws":
			http.Error(w, "ws disabled", http.StatusUpgradeRequired)
		case "/sse":
			fl, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: open\n\n"))
			fl.Flush()
			close(sseReady)

			select {
			case data := <-txCh:
				_, _ = fmt.Fprintf(w, "data: %s\n\n", base64.StdEncoding.EncodeToString(data))
				fl.Flush()
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
			}
			close(sseDone)
		case "/tx":
			buf := make([]byte, 4096)
			n, _ := r.Body.Read(buf)
			if n > 0 {
				cp := append([]byte(nil), buf[:n]...)
				select {
				case txCh <- cp:
				default:
				}
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	slot, err := NewCloudRelaySlot(CloudRelayConfig{
		BaseURL:      ts.URL,
		Secret:       "test-secret",
		MonthlyCapGB: 80,
		DataDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewCloudRelaySlot failed: %v", err)
	}
	defer slot.Close()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	conn, err := slot.DialContext(dialCtx, "tcp", "example.com:443")
	if err != nil {
		dialCancel()
		t.Fatalf("DialContext SSE fallback failed: %v", err)
	}
	defer conn.Close()

	<-sseReady
	// Explicitly cancel dialCtx after DialContext succeeded: active SSE stream must stay open!
	dialCancel()

	want := []byte("hello-over-sse-after-dial-cancel")
	if _, err := conn.Write(want); err != nil {
		t.Fatalf("SSE write after dialCancel failed: %v", err)
	}
	got := make([]byte, len(want))
	if _, err := ioReadFull(conn, got); err != nil {
		t.Fatalf("SSE read after dialCancel failed: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("SSE echo mismatch: got=%q want=%q", got, want)
	}
	_ = conn.Close()
	select {
	case <-sseDone:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("expected SSE handler to exit cleanly on conn.Close")
	}
}

type mockPacketConn struct {
	net.Conn
	pkt []byte
}

func (m *mockPacketConn) Read(p []byte) (int, error) {
	return copy(p, m.pkt), nil
}

func TestTurnChannelConnShortBufferAndAlloc(t *testing.T) {
	payload := []byte("abcdefghij")
	frame := WrapChannelData(0x4001, payload)
	tc := &turnChannelConn{
		Conn:      &mockPacketConn{pkt: frame},
		channelID: 0x4001,
	}
	part1 := make([]byte, 4)
	n1, err := tc.Read(part1)
	if err != nil || n1 != 4 || string(part1) != "abcd" {
		t.Fatalf("part1 mismatch: n=%d err=%v got=%q", n1, err, part1[:n1])
	}
	part2 := make([]byte, 8)
	n2, err := tc.Read(part2)
	if err != nil || n2 != 6 || string(part2[:n2]) != "efghij" {
		t.Fatalf("part2 mismatch: n=%d err=%v got=%q", n2, err, part2[:n2])
	}
}

func BenchmarkTurnChannelConnRead(b *testing.B) {
	frame := WrapChannelData(0x4001, bytes.Repeat([]byte("A"), 1200))
	tc := &turnChannelConn{
		Conn:      &mockPacketConn{pkt: frame},
		channelID: 0x4001,
	}
	buf := make([]byte, 1500)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, err := tc.Read(buf)
		if err != nil || n != 1200 {
			b.Fatalf("unexpected read: n=%d err=%v", n, err)
		}
	}
}
