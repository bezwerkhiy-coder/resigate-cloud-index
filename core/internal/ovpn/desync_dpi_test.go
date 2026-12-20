package ovpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func makeTestSelfSignedCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func captureRealClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	helloCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		if n > 0 {
			helloCh <- append([]byte(nil), buf[:n]...)
		} else {
			helloCh <- nil
		}
		_ = c2.Close()
	}()

	tc := tls.Client(c1, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	_ = tc.SetDeadline(time.Now().Add(500 * time.Millisecond))
	_ = tc.Handshake()
	return <-helloCh
}

func TestFindTLSSNIMidSLDAndRecordSplit(t *testing.T) {
	hello := captureRealClientHello(t, "www.microsoft.com")
	if len(hello) < 60 {
		t.Fatalf("captured ClientHello too short: %d", len(hello))
	}
	wireOff, ok := FindTLSSNIMidSLDWireOffset(hello)
	if !ok {
		t.Fatalf("expected midsld SNI offset for www.microsoft.com")
	}
	// Verify cut lands right inside "microsoft" ("micr|osoft").
	idx := bytes.Index(hello, []byte("www.microsoft.com"))
	if idx < 0 {
		t.Fatalf("SNI not found in ClientHello")
	}
	wantCut := idx + len("www.") + len("microsoft")/2
	if wireOff != wantCut {
		t.Fatalf("wireOff=%d want=%d", wireOff, wantCut)
	}

	payOff, ok := FindTLSSNIMidSLD(hello)
	if !ok || payOff != wireOff-5 {
		t.Fatalf("payload offset mismatch: got %d ok=%v", payOff, ok)
	}

	// Verify 2-record and 3-record splits preserve exact TLS handshake payload bytes.
	for _, cuts := range [][]int{{payOff}, {1, payOff}} {
		recs, ok := SplitTLSClientHelloRecord(hello, cuts...)
		if !ok || len(recs) != len(cuts)+1 {
			t.Fatalf("SplitTLSClientHelloRecord(%v) failed: got %d recs", cuts, len(recs))
		}
		var reassembled []byte
		for _, r := range recs {
			if len(r) < 6 || r[0] != 0x16 {
				t.Fatalf("invalid TLS record header: %x", r[:min(len(r), 5)])
			}
			rLen := int(binary.BigEndian.Uint16(r[3:5]))
			if rLen != len(r)-5 {
				t.Fatalf("record length mismatch: hdr=%d actual=%d", rLen, len(r)-5)
			}
			reassembled = append(reassembled, r[5:]...)
		}
		if !bytes.Equal(reassembled, hello[5:]) {
			t.Fatalf("reassembled ClientHello payload differs from original!")
		}
	}
}

func TestDesyncTLSConnRealTLS13Handshake(t *testing.T) {
	cert := makeTestSelfSignedCert(t, "cdn.jsdelivr.net")
	strats := []string{
		DesyncStratTCPSplitMidSLD,
		DesyncStratWssizeSplitMidSLD,
		DesyncStratTLSRecMidSLD,
		DesyncStratMultiRec3Seg,
		DesyncStratWssizeRecMidSLD,
		DesyncStratSplit3,
		DesyncStratPlain,
	}

	for _, strat := range strats {
		t.Run(strat, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer ln.Close()

			srvErr := make(chan error, 1)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					srvErr <- err
					return
				}
				defer conn.Close()
				tlsSrv := tls.Server(conn, &tls.Config{
					Certificates: []tls.Certificate{cert},
					MinVersion:   tls.VersionTLS13,
				})
				_ = tlsSrv.SetDeadline(time.Now().Add(3 * time.Second))
				if err := tlsSrv.Handshake(); err != nil {
					srvErr <- err
					return
				}
				buf := make([]byte, 16)
				n, err := io.ReadFull(tlsSrv, buf[:4])
				if err != nil || string(buf[:n]) != "PING" {
					srvErr <- err
					return
				}
				_, err = tlsSrv.Write([]byte("PONG"))
				srvErr <- err
			}()

			raw, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			dc := NewDesyncTLSConn(raw, strat, true)
			tlsCli := tls.Client(dc, &tls.Config{
				ServerName:         "cdn.jsdelivr.net",
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
			})
			_ = tlsCli.SetDeadline(time.Now().Add(3 * time.Second))
			if err := tlsCli.Handshake(); err != nil {
				_ = tlsCli.Close()
				t.Fatalf("TLS 1.3 handshake failed under %s: %v", strat, err)
			}
			dc.RestoreFullWindow()
			if _, err := tlsCli.Write([]byte("PING")); err != nil {
				t.Fatalf("write: %v", err)
			}
			rep := make([]byte, 4)
			if _, err := io.ReadFull(tlsCli, rep); err != nil || string(rep) != "PONG" {
				t.Fatalf("read reply: %q err=%v", string(rep), err)
			}
			_ = tlsCli.Close()
			if err := <-srvErr; err != nil {
				t.Fatalf("server err: %v", err)
			}
		})
	}
}

func TestCircularOrchestratorRotation(t *testing.T) {
	o := NewCircularOrchestrator([]string{DesyncStratTLSRecMidSLD, DesyncStratOOBMidSLD, DesyncStratWssizeRecMidSLD})
	if got := o.Pick("example.org"); got != DesyncStratTLSRecMidSLD {
		t.Fatalf("initial pick=%s", got)
	}
	// Instant rotation on 16kb_stall
	next := o.RecordFailure("example.org", DesyncStratTLSRecMidSLD, "16kb_stall")
	if next != DesyncStratOOBMidSLD {
		t.Fatalf("expected instant rotation to oob_midsld, got %s", next)
	}
	// Generic timeout requires 2 consecutive fails
	still := o.RecordFailure("example.org", DesyncStratOOBMidSLD, "timeout")
	if still != DesyncStratOOBMidSLD {
		t.Fatalf("expected stay on 1st timeout, got %s", still)
	}
	rot := o.RecordFailure("example.org", DesyncStratOOBMidSLD, "timeout")
	if rot != DesyncStratWssizeRecMidSLD {
		t.Fatalf("expected rotate on 2nd timeout, got %s", rot)
	}
	o.RecordSuccess("example.org", DesyncStratWssizeRecMidSLD)
	if got := o.Pick("example.org"); got != DesyncStratWssizeRecMidSLD {
		t.Fatalf("expected locked winner, got %s", got)
	}
}

func TestWilsonBanditRankingAndNetworkProfiles(t *testing.T) {
	if WilsonLowerBound(0, 0) != 0 || WilsonLowerBound(0, 10) != 0 {
		t.Fatal("expected 0 Wilson lower bound with 0 wins")
	}
	// 10/10 beats 1/1 despite equal empirical 100% win rate!
	w10 := WilsonLowerBound(10, 10)
	w1 := WilsonLowerBound(1, 1)
	if !(w10 > w1 && w10 > 0.70 && w1 > 0.15) {
		t.Fatalf("unexpected Wilson scores: w10=%v w1=%v", w10, w1)
	}

	o := NewCircularOrchestrator([]string{DesyncStratTCPSplitMidSLD, DesyncStratOOBMidSLD, DesyncStratTLSRecMidSLD})
	o.SetNetworkProfile("cellular:25099")
	o.RecordSuccess("host-a", DesyncStratTCPSplitMidSLD)
	for i := 0; i < 6; i++ {
		o.RecordSuccess("host-b", DesyncStratOOBMidSLD)
	}
	if w := o.NetworkWinner(); w != DesyncStratOOBMidSLD {
		t.Fatalf("expected OOBMidSLD promoted by Wilson score, got %s", w)
	}
	// Switching to a fresh Wi-Fi profile keeps cellular winner isolated and recoverable.
	o.SetNetworkProfile("wifi:Home5G")
	if w := o.RawNetworkWinner(); w != "" {
		t.Fatalf("expected empty raw winner on fresh profile, got %s", w)
	}
	o.RecordSuccess("host-c", DesyncStratTLSRecMidSLD)
	o.SetNetworkProfile("cellular:25099")
	if w := o.NetworkWinner(); w != DesyncStratOOBMidSLD {
		t.Fatalf("expected cellular winner restored after profile switch, got %s", w)
	}
}

func TestDesyncUDPBlobsSoftEtherSafety(t *testing.T) {
	stun := BuildFakeSTUNBinding()
	if len(stun) < 48 || len(stun) > 200 {
		t.Fatalf("unexpected STUN blob len=%d", len(stun))
	}
	if binary.BigEndian.Uint32(stun[4:8]) != 0x2112A442 {
		t.Fatalf("STUN magic cookie mismatch")
	}
	if stun[9]&0x80 == 0 {
		t.Fatalf("STUN byte[9] must set >= 0x80 for SoftEther safety")
	}

	dtls := BuildFakeDTLSClientHello()
	if len(dtls) < 150 || len(dtls) > 350 || dtls[0] != 0x16 || dtls[1] != 0xFE || dtls[2] != 0xFD {
		t.Fatalf("unexpected DTLS blob header/len=%d", len(dtls))
	}
	if dtls[9]&0x80 == 0 {
		t.Fatalf("DTLS byte[9] must set >= 0x80 for SoftEther safety")
	}

	quic := BuildFakeQUICBurst()
	if len(quic) < 1200 || len(quic) > 1260 || quic[0] != 0xC3 || quic[9]&0x80 == 0 {
		t.Fatalf("unexpected QUIC burst blob: len=%d b0=%x b9=%x", len(quic), quic[0], quic[9])
	}
}

func TestStealthTCPFingerprintFlag(t *testing.T) {
	SetDesyncRuntimeFlags(true, true, true, true, true, true)
	if !IsStealthTCPFingerprintEnabled() {
		t.Fatalf("expected stealth TCP fingerprint flag true")
	}
	SetDesyncRuntimeFlags(true, true, true, true, true, false)
	if IsStealthTCPFingerprintEnabled() {
		t.Fatalf("expected stealth TCP fingerprint flag false")
	}
	SetDesyncRuntimeFlags(true, true, true, true, true, true)
}

func TestDesyncTLSConnOnlyLocksWssizeOnWssizeStrategies(t *testing.T) {
	SetDesyncRuntimeFlags(true, true, true, true, true, true)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	cases := []struct {
		strat      string
		wantWssize bool
	}{
		{DesyncStratPlain, false},
		{DesyncStratTCPSplitMidSLD, false},
		{DesyncStratTLSRecMidSLD, false},
		{DesyncStratMultiRec3Seg, false},
		{DesyncStratWssizeSplitMidSLD, true},
		{DesyncStratWssizeRecMidSLD, true},
	}
	for _, tc := range cases {
		raw, derr := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
		if derr != nil {
			t.Fatalf("dial (%s): %v", tc.strat, derr)
		}
		dc := NewDesyncTLSConn(raw, tc.strat, true)
		if dc.wssizeActive != tc.wantWssize {
			_ = raw.Close()
			t.Fatalf("strategy %s: wssizeActive=%v want %v (must not set SOCK_RCVBUF_LOCK on non-wssize sockets)", tc.strat, dc.wssizeActive, tc.wantWssize)
		}
		dc.RestoreFullWindow()
		if dc.wssizeActive {
			_ = raw.Close()
			t.Fatalf("strategy %s: RestoreFullWindow left wssizeActive=true", tc.strat)
		}
		_ = raw.Close()
	}
}

func TestSoftEtherUTLSChrome133MLKEM768HandshakeAndMidSLD(t *testing.T) {
	SetDesyncRuntimeFlags(true, true, true, true, true, true)
	cert := makeTestSelfSignedCert(t, "cdn.jsdelivr.net")
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	// Verify raw HelloChrome_133 ClientHello carries X25519MLKEM768 (0x11ec) and locates midsld accurately.
	c1, c2 := net.Pipe()
	rawCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 4096)
		n, _ := c2.Read(buf)
		_ = c2.Close()
		rawCh <- buf[:n]
	}()
	probeConn := utls.UClient(c1, &utls.Config{
		ServerName:         "www.microsoft.com",
		InsecureSkipVerify: true,
	}, utls.HelloChrome_133)
	_ = probeConn.SetDeadline(time.Now().Add(time.Second))
	_ = probeConn.Handshake()
	_ = c1.Close()
	chBytes := <-rawCh
	if len(chBytes) < 1200 {
		t.Fatalf("expected large PQ HelloChrome_133 ClientHello (>=1200 B), got %d B", len(chBytes))
	}
	if !bytes.Contains(chBytes, []byte{0x11, 0xec}) {
		t.Fatal("expected HelloChrome_133 ClientHello to contain X25519MLKEM768 curve ID (0x11ec)")
	}
	if cut, ok := FindTLSSNIMidSLDWireOffset(chBytes); !ok || cut <= 5 || cut >= len(chBytes) {
		t.Fatalf("FindTLSSNIMidSLDWireOffset failed on shuffled PQ Chrome 133 ClientHello (ok=%v cut=%d len=%d)", ok, cut, len(chBytes))
	}

	// Verify real end-to-end openSoftEtherTLS TLS 1.3 handshake increments PQ hit counter.
	srvErr := make(chan error, 1)
	go func() {
		conn, aerr := ln.Accept()
		if aerr != nil {
			srvErr <- aerr
			return
		}
		defer conn.Close()
		tlsSrv := tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
		})
		_ = tlsSrv.SetDeadline(time.Now().Add(3 * time.Second))
		if herr := tlsSrv.Handshake(); herr != nil {
			srvErr <- herr
			return
		}
		buf := make([]byte, 4)
		if _, rerr := io.ReadFull(tlsSrv, buf); rerr != nil {
			srvErr <- rerr
			return
		}
		_, werr := tlsSrv.Write([]byte("OK!!"))
		srvErr <- werr
	}()

	beforePQ, _ := SoftEtherUTLSStats()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cli, br, derr := openSoftEtherTLS(ctx, &net.Dialer{Timeout: 2 * time.Second}, ln.Addr().String(), "cdn.jsdelivr.net", false)
	if derr != nil {
		t.Fatalf("openSoftEtherTLS with Chrome 133 PQ failed: %v", derr)
	}
	defer cli.Close()
	if _, err := cli.Write([]byte("PING")); err != nil {
		t.Fatalf("cli write: %v", err)
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(br, rep); err != nil || string(rep) != "OK!!" {
		t.Fatalf("cli read: %q err=%v", string(rep), err)
	}
	if serr := <-srvErr; serr != nil {
		t.Fatalf("server err: %v", serr)
	}
	afterPQ, _ := SoftEtherUTLSStats()
	if afterPQ <= beforePQ {
		t.Fatalf("expected SoftEtherUTLSStats chromePQ to increment (%d -> %d)", beforePQ, afterPQ)
	}
}
