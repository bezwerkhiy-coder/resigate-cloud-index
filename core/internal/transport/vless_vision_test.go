package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestVlessVisionConfigSupportAndHeader(t *testing.T) {
	pbkRaw := make([]byte, 32)
	_, _ = rand.Read(pbkRaw)
	pbk := base64.RawURLEncoding.EncodeToString(pbkRaw)

	// Vision on REALITY & TLS TCP -> supported; UDP443 supported too.
	for _, uri := range []string{
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=example.com&pbk=" + pbk,
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls&type=tcp&flow=xtls-rprx-vision-udp443&sni=example.com",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls&type=httpupgrade&path=/upgrade&host=cdn.example.com",
	} {
		cfg, err := ParseVlessURI(uri)
		if err != nil || !cfg.IsSupported() {
			t.Fatalf("expected URI supported (%s): err=%v cfg=%+v", uri, err, cfg)
		}
	}

	// Vision over WS / security=none / unknown flow -> rejected cleanly.
	for _, bad := range []string{
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls&type=ws&flow=xtls-rprx-vision",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=none&type=tcp&flow=xtls-rprx-vision",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=tls&type=tcp&flow=xtls-rprx-splice",
	} {
		if cfg, err := ParseVlessURI(bad); err == nil && cfg.IsSupported() {
			t.Fatalf("expected invalid combo to be unsupported: %s", bad)
		}
	}

	// Verify exact VLESS v0 protobuf Addons encoding for xtls-rprx-vision-udp443 -> "xtls-rprx-vision".
	var uuid [16]byte
	rawU, _ := hex.DecodeString("11111111222233334444555555555555")
	copy(uuid[:], rawU)
	hdr, err := EncodeVLESSRequestWithFlow(uuid, "xtls-rprx-vision-udp443", 0x01, "1.1.1.1:443")
	if err != nil {
		t.Fatal(err)
	}
	// Version(0) + UUID(16) + AddonsLen(18) + 0x0a + 16 + "xtls-rprx-vision" + Cmd(0x01) + Port(443) + Atyp(1) + 1.1.1.1
	wantFlow := "xtls-rprx-vision"
	if hdr[0] != 0x00 || hdr[17] != byte(2+len(wantFlow)) || hdr[18] != 0x0a || hdr[19] != byte(len(wantFlow)) {
		t.Fatalf("malformed VLESS Vision protobuf addons prefix: %x", hdr[:25])
	}
	if string(hdr[20:20+len(wantFlow)]) != wantFlow {
		t.Fatalf("unexpected encoded flow string: %q", string(hdr[20:20+len(wantFlow)]))
	}
}

func makeSelfSignedTLSConfig(t *testing.T, cn string, nextProtos []string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		NextProtos:   nextProtos,
		MinVersion:   tls.VersionTLS13,
	}
}

func TestVisionPaddingUnpaddingAndDirectCopyUnwrap(t *testing.T) {
	srvTLSCfg := makeSelfSignedTLSConfig(t, "127.0.0.1", []string{"h2", "http/1.1"})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	wantFlow := "xtls-rprx-vision"

	// Mock Xray Vision server: verifies VLESS addons header, decodes Vision ClientHello block,
	// replies with Vision-padded TLS 1.3 ServerHello, reads Client AppData with CommandPaddingDirect (0x02),
	// writes Response AppData with CommandPaddingDirect (0x02) + IMMEDIATELY coalesced raw TCP bytes!
	srvErrCh := make(chan error, 1)
	go func() {
		rawSrv, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer rawSrv.Close()
		tlsSrv := tls.Server(rawSrv, srvTLSCfg)
		if err := tlsSrv.Handshake(); err != nil {
			srvErrCh <- err
			return
		}

		// 1. Read VLESS header: ver(1) + uuid(16) + addonsLen(1)
		var pre [18]byte
		if _, err := io.ReadFull(tlsSrv, pre[:]); err != nil {
			srvErrCh <- err
			return
		}
		addons := make([]byte, pre[17])
		if _, err := io.ReadFull(tlsSrv, addons); err != nil {
			srvErrCh <- err
			return
		}
		if !bytes.Contains(addons, []byte(wantFlow)) {
			srvErrCh <- io.ErrUnexpectedEOF
			return
		}
		// Consume cmd(1) + port(2) + atyp(1) + ipv4(4) for target 93.184.216.34:443
		var tail [8]byte
		if _, err := io.ReadFull(tlsSrv, tail[:]); err != nil {
			srvErrCh <- err
			return
		}

		// 2. Read Vision ClientHello block (UUID 16B + cmd(1) + cLen(2) + pLen(2) + content + pad).
		var uGot [16]byte
		if _, err := io.ReadFull(tlsSrv, uGot[:]); err != nil {
			srvErrCh <- err
			return
		}
		var bHdr [5]byte
		if _, err := io.ReadFull(tlsSrv, bHdr[:]); err != nil {
			srvErrCh <- err
			return
		}
		cLen := int(binary.BigEndian.Uint16(bHdr[1:3]))
		pLen := int(binary.BigEndian.Uint16(bHdr[3:5]))
		clientHello := make([]byte, cLen)
		if _, err := io.ReadFull(tlsSrv, clientHello); err != nil {
			srvErrCh <- err
			return
		}
		if pLen > 0 {
			_, _ = io.CopyN(io.Discard, tlsSrv, int64(pLen))
		}
		if len(clientHello) < 6 || clientHello[0] != 0x16 || clientHello[5] != 0x01 {
			srvErrCh <- io.ErrUnexpectedEOF
			return
		}

		// 3. Send VLESS response header [0,0] + Vision block containing synthetic TLS 1.3 ServerHello (cipher 0x1301 + ext 0x002b).
		sh := make([]byte, 90)
		sh[0], sh[1], sh[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(sh[3:5], uint16(len(sh)-5))
		sh[5] = 0x02 // ServerHello
		sh[43] = 0x00 // sid len
		sh[44], sh[45] = 0x13, 0x01 // TLS_AES_128_GCM_SHA256
		copy(sh[70:], visionTLS13SupportedVersions)

		respBlock := buildVisionPaddedBlock(sh, visionCmdContinue, &uuid, true)
		var out1 bytes.Buffer
		out1.Write([]byte{0x00, 0x00})
		out1.Write(respBlock)
		if _, err := tlsSrv.Write(out1.Bytes()); err != nil {
			srvErrCh <- err
			return
		}

		// 4. Client next sends inner TLS 1.3 AppData -> must emit CommandPaddingDirect (0x02)!
		if _, err := io.ReadFull(tlsSrv, bHdr[:]); err != nil {
			srvErrCh <- err
			return
		}
		if bHdr[0] != visionCmdDirect {
			srvErrCh <- io.ErrShortBuffer
			return
		}
		cLen = int(binary.BigEndian.Uint16(bHdr[1:3]))
		pLen = int(binary.BigEndian.Uint16(bHdr[3:5]))
		appData := make([]byte, cLen)
		if _, err := io.ReadFull(tlsSrv, appData); err != nil {
			srvErrCh <- err
			return
		}
		if pLen > 0 {
			_, _ = io.CopyN(io.Discard, tlsSrv, int64(pLen))
		}

		// 5. Reply with Vision block CommandPaddingDirect containing inner TLS AppData AND IMMEDIATELY
		// write raw TCP bytes on rawSrv right behind it (testing rawInput coalesced-read drain)!
		innerResp := append([]byte{0x17, 0x03, 0x03, 0x00, 0x05}, []byte("FIRST")...)
		directBlk := buildVisionPaddedBlock(innerResp, visionCmdDirect, nil, true)
		if _, err := tlsSrv.Write(directBlk); err != nil {
			srvErrCh <- err
			return
		}
		// Immediately send raw direct-copy tail WITHOUT outer TLS!
		if _, err := rawSrv.Write([]byte("COALESCED-RAW-TAIL!")); err != nil {
			srvErrCh <- err
			return
		}

		// Verify client switched Write to rawTCP too (no outer TLS wrapper around client direct payload!).
		var directGot [12]byte
		if _, err := io.ReadFull(rawSrv, directGot[:]); err != nil {
			srvErrCh <- err
			return
		}
		if string(directGot[:]) != "CLIENT-RAW!!" {
			srvErrCh <- io.ErrUnexpectedEOF
			return
		}
		srvErrCh <- nil
	}()

	uStr := "vless://" + hex.EncodeToString(uuid[:]) + "@" + ln.Addr().String() + "?security=tls&type=tcp&flow=xtls-rprx-vision&allowInsecure=1&sni=127.0.0.1#TestVision"
	cfg, err := ParseVlessURI(uStr)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := NewVlessXHTTPSlot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := slot.DialContext(ctx, "tcp", "93.184.216.34:443")
	if err != nil {
		t.Fatalf("Vision DialContext failed: %v", err)
	}
	defer conn.Close()

	// Send synthetic inner ClientHello (triggers isInnerTLS = true).
	fakeCH := make([]byte, 64)
	fakeCH[0], fakeCH[1], fakeCH[2], fakeCH[5] = 0x16, 0x03, 0x01, 0x01
	if _, err := conn.Write(fakeCH); err != nil {
		t.Fatalf("Vision write ClientHello failed: %v", err)
	}

	// Read synthetic inner ServerHello (triggers enableXTLS = true).
	shGot := make([]byte, 90)
	if _, err := io.ReadFull(conn, shGot); err != nil {
		t.Fatalf("Vision read ServerHello failed: %v", err)
	}

	// Send complete inner TLS 1.3 AppData record -> triggers CommandPaddingDirect + raw write mode.
	appReq := append([]byte{0x17, 0x03, 0x03, 0x00, 0x04}, []byte("PING")...)
	if _, err := conn.Write(appReq); err != nil {
		t.Fatalf("Vision write AppData failed: %v", err)
	}

	// Wait briefly so both outer TLS record and coalesced raw TCP bytes arrive in rawInput together.
	time.Sleep(40 * time.Millisecond)

	// Read BOTH the FIRST direct block payload AND the coalesced raw TCP bytes with ZERO loss!
	gotBuf := make([]byte, len(append([]byte{0x17, 0x03, 0x03, 0x00, 0x05}, []byte("FIRSTCOALESCED-RAW-TAIL!")...)))
	if _, err := io.ReadFull(conn, gotBuf); err != nil {
		t.Fatalf("Vision coalesced direct-copy read failed: %v", err)
	}
	if !bytes.HasSuffix(gotBuf, []byte("FIRSTCOALESCED-RAW-TAIL!")) {
		t.Fatalf("coalesced raw TCP mismatch: %q", string(gotBuf))
	}

	// Write raw directly to server without outer TLS.
	if _, err := conn.Write([]byte("CLIENT-RAW!!")); err != nil {
		t.Fatalf("Vision raw direct write failed: %v", err)
	}

	if err := <-srvErrCh; err != nil {
		t.Fatalf("mock Vision server error: %v", err)
	}
}

func TestVlessHTTPUpgradeLoopback(t *testing.T) {
	srvTLSCfg := makeSelfSignedTLSConfig(t, "127.0.0.1", []string{"http/1.1"})
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLSCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var uuid [16]byte
	_, _ = rand.Read(uuid[:])

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		// Read until blank line of HTTP/1.1 Upgrade request.
		for {
			lnStr, rerr := br.ReadString('\n')
			if rerr != nil || lnStr == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		// Consume VLESS header: ver(1)+uuid(16)+addons(1)+cmd(1)+port(2)+atyp(1)+ip4(4) = 26 bytes
		var hdr [26]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x00, 0x00}) // VLESS response
		_, _ = io.Copy(c, br)              // Echo app payload
	}()

	uStr := "vless://" + hex.EncodeToString(uuid[:]) + "@" + ln.Addr().String() + "?security=tls&type=httpupgrade&path=/upgrade&host=cdn.example.com&allowInsecure=1&sni=127.0.0.1#HU"
	cfg, err := ParseVlessURI(uStr)
	if err != nil {
		t.Fatal(err)
	}
	slot, err := NewVlessXHTTPSlot(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, err := slot.DialContext(ctx, "tcp", "1.1.1.1:80")
	if err != nil {
		t.Fatalf("HTTPUpgrade DialContext failed: %v", err)
	}
	defer conn.Close()

	msg := []byte("GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("httpupgrade echo mismatch: got %q want %q", string(got), string(msg))
	}
}

func TestVisionMultiChunkNonTLSPayloadNoTruncation(t *testing.T) {
	cSide, sSide := net.Pipe()
	defer cSide.Close()
	defer sSide.Close()

	var uuid [16]byte
	_, _ = rand.Read(uuid[:])
	vlessHdr, err := EncodeVLESSRequestWithFlow(uuid, "xtls-rprx-vision", 0x01, "1.1.1.1:80")
	if err != nil {
		t.Fatal(err)
	}

	vc := newVisionConn(cSide, nil, uuid, vlessHdr)
	// Simulate 8 packets previously filtered with non-TLS traffic so packetsToFilter reaches 0 (<=1)
	// during a large >8192 byte Write that produces 2+ chunks.
	vc.packetsToFilter = 1

	readDone := make(chan []byte, 1)
	go func() {
		defer sSide.Close()
		all, _ := io.ReadAll(sSide)
		readDone <- all
	}()

	payload := bytes.Repeat([]byte("A1B2C3D4"), 1500) // 12,000 bytes (> 8171 chunk threshold)
	n, err := vc.Write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("vision multi-chunk Write failed: n=%d want=%d err=%v", n, len(payload), err)
	}
	_ = cSide.Close()

	wire := <-readDone
	if !bytes.HasPrefix(wire, vlessHdr) {
		t.Fatalf("expected VLESS header prefix")
	}
	rest := wire[len(vlessHdr)+16:] // skip header + UUID
	if len(rest) < 5 {
		t.Fatalf("wire too short after header+uuid: %d", len(rest))
	}
	cLen1 := int(binary.BigEndian.Uint16(rest[1:3]))
	pLen1 := int(binary.BigEndian.Uint16(rest[3:5]))
	chunk1 := rest[5 : 5+cLen1]
	tail := rest[5+cLen1+pLen1:]
	reconstructed := append(append([]byte(nil), chunk1...), tail...)
	if !bytes.Equal(reconstructed, payload) {
		t.Fatalf("truncated or mismatched multi-chunk non-TLS payload: got %d bytes, want %d bytes", len(reconstructed), len(payload))
	}
}
