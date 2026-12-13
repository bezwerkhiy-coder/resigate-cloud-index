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
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestWarpWGBuildConfigDefaults(t *testing.T) {
	_, _, privB64, _ := genTestWGKeyPair(t)
	_, _, _, peerPubB64 := genTestWGKeyPair(t)
	acc := &WarpWGAccount{
		DeviceID:         "dev-1",
		PrivateKeyB64:    privB64,
		PeerPublicKeyB64: peerPubB64,
		IPv4:             "172.16.0.99",
		Reserved:         [3]byte{16, 0, 99},
		Endpoint:         "188.114.96.1:2408",
	}
	cfg, err := BuildWarpAWGConfig(acc, "", nil)
	if err != nil {
		t.Fatalf("BuildWarpAWGConfig failed: %v", err)
	}
	if cfg.SourceKind != "warp_awg" || !cfg.HasReserved || cfg.Reserved != ([3]byte{16, 0, 99}) {
		t.Fatalf("unexpected WARP AWG config: %+v", cfg)
	}
	if cfg.S1 != 0 || cfg.S2 != 0 || cfg.H1Min != 1 || cfg.H4Min != 4 || cfg.Jc == 0 {
		t.Fatalf("Cloudflare WARP AWG must preserve H1..H4=1..4, S1..S4=0 and Jc>0: %+v", cfg)
	}
}

func TestMasqueH2ConnectIPLoopback(t *testing.T) {
	srvTLSCfg := makeSelfSignedTLSConfig(t, "127.0.0.1", []string{"h2"})
	srvTLSCfg.ClientAuth = tls.RequestClientCert
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLSCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(priv)

	srvErrCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer c.Close()

		var preface [len(http2.ClientPreface)]byte
		if _, err := io.ReadFull(c, preface[:]); err != nil || string(preface[:]) != http2.ClientPreface {
			srvErrCh <- fmt.Errorf("bad h2 preface: %v", err)
			return
		}
		fr := http2.NewFramer(c, c)
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		_ = fr.WriteSettings(http2.Setting{ID: http2.SettingID(h2SettingEnableConnectProtocol), Val: 1})

		var hdrBuf bytes.Buffer
		enc := hpack.NewEncoder(&hdrBuf)
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = enc.WriteField(hpack.HeaderField{Name: "capsule-protocol", Value: "?1"})

		gotExtendedConnect := false
		gotRouteAdv := false
		var streamBuf []byte
		for {
			f, err := fr.ReadFrame()
			if err != nil {
				srvErrCh <- err
				return
			}
			switch v := f.(type) {
			case *http2.SettingsFrame:
				if !v.IsAck() {
					_ = fr.WriteSettingsAck()
				}
			case *http2.MetaHeadersFrame:
				m := map[string]string{}
				for _, hf := range v.Fields {
					m[hf.Name] = hf.Value
				}
				if m[":method"] == "CONNECT" && m[":protocol"] == warpMASQUEProto && m[":authority"] == "cloudflareaccess.com" {
					gotExtendedConnect = true
					_ = fr.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      v.StreamID,
						BlockFragment: hdrBuf.Bytes(),
						EndHeaders:    true,
					})
				}
			case *http2.DataFrame:
				streamBuf = append(streamBuf, v.Data()...)
				for len(streamBuf) > 0 {
					ct, n1, e1 := quicvarint.Parse(streamBuf)
					cl, n2, e2 := quicvarint.Parse(streamBuf[n1:])
					if e1 != nil || e2 != nil || len(streamBuf) < n1+n2+int(cl) {
						break
					}
					payload := streamBuf[n1+n2 : n1+n2+int(cl)]
					streamBuf = streamBuf[n1+n2+int(cl):]
					if ct == 0x03 && len(payload) == 44 {
						gotRouteAdv = true
					}
					if ct == 0x00 && len(payload) > 1 && payload[0] == 0x00 {
						// Echo datagram capsule back split across 2 HTTP/2 DATA frames to verify capsule deframer!
						replyPkt := makeTestIPv4UDP(
							netip.AddrFrom4([4]byte(payload[1+16:1+20])),
							netip.AddrFrom4([4]byte(payload[1+12:1+16])),
							binary.BigEndian.Uint16(payload[1+22:1+24]),
							binary.BigEndian.Uint16(payload[1+20:1+22]),
							payload[1+28:],
						)
						capBytes := encodeDatagramCapsule(replyPkt)
						split := len(capBytes) / 2
						_ = fr.WriteData(v.StreamID, false, capBytes[:split])
						_ = fr.WriteData(v.StreamID, false, capBytes[split:])
						if !gotExtendedConnect || !gotRouteAdv {
							srvErrCh <- fmt.Errorf("connect=%v routeAdv=%v", gotExtendedConnect, gotRouteAdv)
						} else {
							srvErrCh <- nil
						}
						return
					}
				}
			}
		}
	}()

	acc := &WarpAccount{
		AccountVersion: 2,
		DeviceID:       "masque-test",
		PrivateKeyB64:  base64.StdEncoding.EncodeToString(pkcs8),
		IPv4:           "172.16.0.2",
	}
	probe := WarpProbeResult{
		Mode:     WarpPathH2,
		Endpoint: ln.Addr().String(),
		SNI:      "chatgpt.com",
		RTTMs:    5,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, err := ConnectWarpSlot(ctx, acc, probe, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
	if err != nil {
		t.Fatalf("ConnectWarpSlot H2 failed: %v", err)
	}
	defer ws.Close()

	gotCh := make(chan []byte, 2)
	ws.SetNATDemux(func(pkt []byte) bool {
		gotCh <- append([]byte(nil), pkt...)
		return true
	})

	reqPkt := makeTestIPv4UDP(netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1"), 51111, 443, []byte("masque-h2-ok"))
	if !ws.SendRawIP(reqPkt) {
		t.Fatal("SendRawIP H2 failed")
	}

	select {
	case got := <-gotCh:
		if !bytes.HasSuffix(got, []byte("masque-h2-ok")) {
			t.Fatalf("unexpected fragmented MASQUE H2 capsule payload: %q", string(got))
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for fragmented MASQUE H2 datagram capsule")
	}
	if err := <-srvErrCh; err != nil {
		t.Fatalf("mock MASQUE H2 server error: %v", err)
	}
}

// TestLiveWarpAndVision exercises real ISP connectivity against Cloudflare WARP-AWG / MASQUE
// and live VLESS Vision / HTTPUpgrade nodes when RESIGATE_LIVE_NET=1.
func TestLiveWarpAndVision(t *testing.T) {
	if os.Getenv("RESIGATE_LIVE_NET") != "1" {
		t.Skip("set RESIGATE_LIVE_NET=1 to run live ISP network checks")
	}
	ResetWarpSkipCooldown()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()

	// 1. Live WARP-AWG registration + multi-endpoint probe.
	wgAcc, err := RegisterWarpWGDevice(ctx, nil)
	if err != nil {
		t.Logf("LIVE RegisterWarpWGDevice direct error (api.cloudflareclient.com may require VPN): %v", err)
	} else {
		t.Logf("LIVE RegisterWarpWGDevice OK: id=%s ip=%s reserved=%v peer=%s", wgAcc.DeviceID, wgAcc.IPv4, wgAcc.Reserved, wgAcc.PeerPublicKeyB64[:12])
		awgCtx, awgCancel := context.WithTimeout(ctx, 12*time.Second)
		awgSlot, awgRes := ProbeWarpAWG(awgCtx, wgAcc, DefaultWarpAWGEndpoints, []netip.Addr{netip.MustParseAddr("1.1.1.1")})
		awgCancel()
		t.Logf("LIVE ProbeWarpAWG verdict: mode=%s ep=%s rtt=%dms reason=%s", awgRes.Mode.String(), awgRes.Endpoint, awgRes.RTTMs, awgRes.Reason)
		if awgSlot != nil {
			hCtx, hCancel := context.WithTimeout(ctx, 4*time.Second)
			rtt, hErr := awgSlot.ProbeHealth(hCtx, nil)
			hCancel()
			_ = awgSlot.Close()
			t.Logf("LIVE WARP-AWG ProbeHealth(1.1.1.1:443): rtt=%dms err=%v", rtt, hErr)
		}
	}

	// 2. Live MASQUE Smart Probe (H3 + H2 + SNI masking) across 18 endpoints.
	ResetWarpSkipCooldown()
	mCtx, mCancel := context.WithTimeout(ctx, 12*time.Second)
	mRes := ProbeWarpMASQUESmart(mCtx, DefaultWarpEndpoints, DefaultWarpMASQUESNIs)
	mCancel()
	t.Logf("LIVE ProbeWarpMASQUESmart verdict: mode=%s ep=%s sni=%s rtt=%dms reason=%s",
		mRes.Mode.String(), mRes.Endpoint, mRes.SNI, mRes.RTTMs, mRes.Reason)

	// 3. Live CP-020 / CP-035 fetch + Vision dial test.
	hc := &http.Client{Timeout: 8 * time.Second}
	for _, packURL := range []string{"https://warp-gen.cyb-portal.org/CP-020", "https://warp-gen.cyb-portal.org/CP-035"} {
		resp, err := hc.Get(packURL)
		if err != nil {
			t.Logf("LIVE fetch %s failed: %v", packURL, err)
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		var visionCount, httpUpCount int
		testedVision := false
		for _, ln := range strings.Split(string(raw), "\n") {
			ln = strings.TrimSpace(ln)
			if !strings.HasPrefix(strings.ToLower(ln), "vless://") {
				continue
			}
			vc, perr := ParseVlessURI(ln)
			if perr != nil || !vc.IsSupported() {
				continue
			}
			if isVisionFlow(vc.Flow) {
				visionCount++
				if !testedVision {
					tCtx, tCancel := context.WithTimeout(ctx, 5*time.Second)
					slot, serr := NewVlessXHTTPSlot(vc)
					if serr == nil {
						rtt, herr := slot.ProbeHealth(tCtx, nil)
						t.Logf("LIVE Vision probe %s:%d (%s) -> rtt=%dms err=%v", vc.Host, vc.Port, vc.Security, rtt, herr)
						_ = slot.Close()
						if herr == nil {
							testedVision = true
						}
					}
					tCancel()
				}
			} else if vc.TransportType == "httpupgrade" {
				httpUpCount++
			}
		}
		t.Logf("LIVE pack %s: visionSupported=%d httpupgradeSupported=%d testedVisionOK=%v", packURL, visionCount, httpUpCount, testedVision)
	}
}

func TestPrioritizeDeleteAndCanceledCooldown(t *testing.T) {
	if DefaultWarpAWGEndpoints[0] != "162.159.195.1:500" {
		t.Fatalf("expected proven 162.159.195.1:500 first in DefaultWarpAWGEndpoints, got %q", DefaultWarpAWGEndpoints[0])
	}
	if warpAWGProbeTimeout < 2200*time.Millisecond {
		t.Fatalf("expected warpAWGProbeTimeout >= 2200ms, got %v", warpAWGProbeTimeout)
	}

	base := []string{"a:1", "b:2", "c:3", "d:4"}
	got := PrioritizeWarpEndpoints(base, []string{"a:1", "c:3"})
	want := []string{"b:2", "d:4", "a:1", "c:3"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("PrioritizeWarpEndpoints mismatch: got %v want %v", got, want)
	}

	dir := t.TempDir()
	wgPath := filepath.Join(dir, "warp_wg_account.json")
	mPath := filepath.Join(dir, "warp_account.json")
	_ = os.WriteFile(wgPath, []byte(`{"id":"1"}`), 0o600)
	_ = os.WriteFile(mPath, []byte(`{"id":"2"}`), 0o600)
	DeleteWarpCachedAccounts(dir)
	if _, err := os.Stat(wgPath); !os.IsNotExist(err) {
		t.Fatalf("expected warp_wg_account.json removed, stat err=%v", err)
	}
	if _, err := os.Stat(mPath); !os.IsNotExist(err) {
		t.Fatalf("expected warp_account.json removed, stat err=%v", err)
	}

	ResetWarpSkipCooldown()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := ProbeWarpMASQUESmart(ctx, []string{"127.0.0.1:1"}, []string{"example.com"})
	if res.Mode != WarpPathSkip {
		t.Fatalf("expected WarpPathSkip on canceled ctx, got %v", res.Mode)
	}
	if IsWarpSkipped(time.Now()) {
		t.Fatal("canceled/timed-out MASQUE probe must NOT impose 15m WarpSkipCooldown")
	}
}
