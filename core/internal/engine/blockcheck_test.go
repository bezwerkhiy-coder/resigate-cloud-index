package engine

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"resigate/core/internal/pool"
	"resigate/core/internal/transport"
)

func mustTestTLSConfig(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa gen: %v", err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509 gen: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}}
}

func TestBlockCheck3Catches16KiBStallAndCachesWinner(t *testing.T) {
	tlsCfg := mustTestTLSConfig(t, "probe.local")

	// Server simulates TSPU 16 KiB cutoff unless total payload limit > 32 KiB is satisfied:
	// First dial drops at 16 KiB for "plain" or short responses -> only serves 40 KiB when "full" simulated.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()

	var connCount int
	var mu sync.Mutex
	go func() {
		for {
			raw, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			mu.Lock()
			connCount++
			id := connCount
			mu.Unlock()
			go func(c net.Conn, idx int) {
				defer c.Close()
				tc := tls.Server(c, tlsCfg)
				_ = tc.SetDeadline(time.Now().Add(2 * time.Second))
				if herr := tc.Handshake(); herr != nil {
					return
				}
				buf := make([]byte, 512)
				_, _ = tc.Read(buf)
				if idx <= 2 {
					// Simulate 16 KiB TSPU cutoff on first two probes!
					_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n"))
					_, _ = tc.Write(make([]byte, 16000))
					return
				}
				_, _ = tc.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 40960\r\n\r\n"))
				_, _ = tc.Write(make([]byte, 40960))
			}(raw, id)
		}
	}()

	// Local fake UDP STUN responder verifying real UDP round-trip.
	udpLn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpLn.Close()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, uerr := udpLn.ReadFrom(buf)
			if uerr != nil {
				return
			}
			if n >= 20 {
				resp := make([]byte, 20)
				binary.BigEndian.PutUint16(resp[0:2], 0x0101)
				copy(resp[4:20], buf[4:20])
				_, _ = udpLn.WriteTo(resp, addr)
			}
		}
	}()

	eng := New()
	eng.mu.Lock()
	eng.cfg.DataDir = t.TempDir()
	eng.networkType = "cellular"
	eng.deviceProfile = "cellular"
	eng.mu.Unlock()
	eng.SetNetworkFingerprint("25099_lte")

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	rep := eng.RunBlockCheckTarget(ctx, "probe.local", ln.Addr().String(), "/test", 32768, []string{udpLn.LocalAddr().String()}, nil)
	if !rep.Success {
		t.Fatalf("expected BlockCheck 3.0 to succeed: %+v", rep)
	}
	if rep.BestTCPStrategy == "" {
		t.Fatal("expected non-empty BestTCPStrategy")
	}
	var sawCutFailure, sawUDPOk bool
	for _, r := range rep.Results {
		if r.Transport == "tcp" && !r.Ok && r.BytesRead > 0 && r.BytesRead < 32768 {
			sawCutFailure = true
		}
		if r.Transport == "udp" && r.Ok {
			sawUDPOk = true
		}
	}
	if !sawCutFailure {
		t.Fatalf("expected >=1 strategy to fail with 16 KiB post-handshake cutoff, got %+v", rep.Results)
	}
	if !sawUDPOk {
		t.Fatalf("expected real UDP STUN probe Ok=true, got %+v", rep.Results)
	}

	// Verify cached restore on the same network key.
	eng.blockCheckCachedWinner.Store("")
	cached, ok := eng.ApplyCachedBlockCheckForNetwork()
	if !ok || !cached.FromCache || cached.BestTCPStrategy != rep.BestTCPStrategy {
		t.Fatalf("expected disk cache restore for same network key, got ok=%v rep=%+v", ok, cached)
	}

	// Strict anti-AI honesty check: enabled=true with 0 compatible bridge slots -> IsAntiAIActive MUST be false!
	eng.antiAI.SetEnabled(true)
	if eng.IsAntiAIActive() {
		t.Fatal("expected IsAntiAIActive() == false when only VPNGate/0 compat slots are running")
	}
	eng.antiAiCompatSlots.Add(1)
	if !eng.IsAntiAIActive() {
		t.Fatal("expected IsAntiAIActive() == true when compatible CloudRelay/WebTunnel slot is active")
	}

	// LiveTelemetry vs ProbedNodes revision delta check.
	live0 := eng.SnapshotLiveTelemetry()
	if len(live0.ProbedNodes) != 0 {
		t.Fatalf("expected live telemetry to omit ProbedNodes, got %d", len(live0.ProbedNodes))
	}
	deltaUnchanged := eng.ProbedNodesIfChanged(live0.ProbedRevision)
	if deltaUnchanged.Changed {
		t.Fatal("expected ProbedNodesIfChanged unchanged on matching revision")
	}
	_ = fmt.Sprintf("verified %s", cached.BestTCPStrategy)
}

func TestEscalateWhitelistBridgeCloudRelayAndLowRAMGate(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	eng := New()
	eng.antiAI.SetEnabled(true)
	cfg := DefaultConfig()
	cfg.DataDir = t.TempDir()
	cfg.CloudRelayURL = strings.Replace(ts.URL, "http://", "http://", 1)
	cfg.CloudRelaySecret = "secret123"
	cfg.CloudRelayMonthlyCapGB = 80
	cfg.TurnRelayAddr = "127.0.0.1:3478"
	cfg.LowRAMMode = true

	p := pool.New(pool.Config{MaxSlots: 4, BasePort: 0})
	defer p.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	// 1. StageWebTunnel adopts CloudRelay and marks BurstReshape / AntiAI compat active.
	eng.escalateWhitelistBridge(ctx, cfg, p, transport.StageWebTunnel)
	if !eng.IsAntiAIActive() {
		t.Fatal("expected IsAntiAIActive() == true after adopting CloudRelay bridge")
	}
	// 2. StageTURN strictly skips when LowRAMMode == true (TV RAM protection).
	before := len(eng.SnapshotLiveTelemetry().Logs)
	eng.escalateWhitelistBridge(ctx, cfg, p, transport.StageTURN)
	logs := eng.SnapshotLiveTelemetry().Logs
	if len(logs) <= before {
		t.Fatal("expected StageTURN LowRAM skip log")
	}
}
