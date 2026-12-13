package transport

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

func genTestWGKeyPair(t *testing.T) (priv, pub [32]byte, privB64, pubB64 string) {
	t.Helper()
	if _, err := rand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	p, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(pub[:], p)
	return priv, pub, base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:])
}

func TestParseWireGuardConfAndBatch(t *testing.T) {
	_, _, privB64, _ := genTestWGKeyPair(t)
	_, _, _, peerPubB64 := genTestWGKeyPair(t)

	portalGateConf := `# PORTAL-DE-01
[Interface]
PrivateKey = ` + privB64 + `
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 9.9.9.9
MTU = 1380
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 22
S3 = 12
S4 = 8
H1 = 100000-100500
H2 = 200000
H3 = 300000
H4 = 400000-400050
I1 = <b 0xc300000001><r 16>
I2 = <t><c>
ContentPaddingAddition = 44
MaxHandshakeAttempts = 12
RandomTrailers = true
DisableCookies = true

[Peer]
PublicKey = ` + peerPubB64 + `
Endpoint = 198.51.100.44:4500
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 30
Reserved = [16, 0, 2]
`

	stdConf := `[Interface]
PrivateKey = ` + privB64 + `
Address = 172.16.0.9/32

[Peer]
PublicKey = ` + peerPubB64 + `
Endpoint = 203.0.113.10:51820
Reserved = FAAC
`

	batch := SplitWireGuardConfBatch(portalGateConf + "\n" + stdConf)
	if len(batch) != 2 {
		t.Fatalf("expected 2 split WireGuard configs, got %d", len(batch))
	}

	c1, err := ParseWireGuardConf(batch[0])
	if err != nil {
		t.Fatalf("ParseWireGuardConf PORTAL GATE failed: %v", err)
	}
	if !c1.HasAmneziaObfs() || c1.Jc != 4 || c1.S1 != 15 || c1.S2 != 22 || c1.S3 != 12 || c1.S4 != 8 {
		t.Fatalf("unexpected AWG obfs params: %+v", c1)
	}
	if c1.H1Min != 100000 || c1.H1Max != 100500 || c1.H4Min != 400000 || c1.H4Max != 400050 {
		t.Fatalf("unexpected H ranges: H1=%d-%d H4=%d-%d", c1.H1Min, c1.H1Max, c1.H4Min, c1.H4Max)
	}
	if !c1.HasReserved || c1.Reserved != ([3]byte{16, 0, 2}) || c1.MTU != 1380 || c1.KeepaliveSec != 30 {
		t.Fatalf("unexpected peer/reserved/mtu: reserved=%v mtu=%d ka=%d", c1.Reserved, c1.MTU, c1.KeepaliveSec)
	}
	if c1.LocalIPv4 != netip.MustParseAddr("10.66.66.2") {
		t.Fatalf("unexpected local IPv4: %v", c1.LocalIPv4)
	}

	c2, err := ParseWireGuardConf(batch[1])
	if err != nil {
		t.Fatalf("ParseWireGuardConf standard WG failed: %v", err)
	}
	if c2.HasAmneziaObfs() || !c2.HasReserved || c2.Reserved != ([3]byte{0x14, 0x00, 0x02}) {
		t.Fatalf("unexpected standard conf parse: obfs=%v res=%v", c2.HasAmneziaObfs(), c2.Reserved)
	}

	if _, err := ParseWireGuardConf("[Interface]\nPrivateKey = bad\n[Peer]\nEndpoint=1.2.3.4:51820"); err == nil {
		t.Fatal("expected error for malformed PrivateKey")
	}
}

func TestCompileCPSPacketAndQUICInitial(t *testing.T) {
	pkt, err := CompileCPSPacket("<b 0xdeadbeef><r 8><rc 6><rd 4><t><c>", 42)
	if err != nil {
		t.Fatalf("CompileCPSPacket failed: %v", err)
	}
	// 4 (hex) + 8 (rand) + 6 (alpha) + 4 (digits) + 4 (ts) + 4 (counter) = 30
	if len(pkt) != 30 || !bytes.Equal(pkt[:4], []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("unexpected compiled CPS length=%d prefix=%x", len(pkt), pkt[:min(4, len(pkt))])
	}
	for i := 12; i < 18; i++ {
		c := pkt[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			t.Fatalf("<rc> byte not alphanumeric: %q", c)
		}
	}
	for i := 18; i < 22; i++ {
		if pkt[i] < '0' || pkt[i] > '9' {
			t.Fatalf("<rd> byte not digit: %q", pkt[i])
		}
	}
	if ctr := binary.BigEndian.Uint32(pkt[26:30]); ctr != 42 {
		t.Fatalf("expected <c>=42, got %d", ctr)
	}

	quicPkt := BuildQUICInitialCPS("www.w3.org")
	if len(quicPkt) != 1200 || (quicPkt[0]&0xc0) != 0xc0 || !bytes.Equal(quicPkt[1:5], []byte{0, 0, 0, 1}) {
		t.Fatalf("invalid QUIC v1 Initial CPS header: len=%d hdr=%x", len(quicPkt), quicPkt[:8])
	}
	if !bytes.Contains(quicPkt, []byte("www.w3.org")) {
		t.Fatal("expected SNI www.w3.org embedded inside QUIC Initial CPS")
	}
}

// runMockWGResponder runs an authentic WireGuard / AmneziaWG Noise_IKpsk2 responder over UDP
// so client handshakes, WARP reserved[3], Cookie Reply (mac2), and bidirectional encrypted data are tested end-to-end.
func runMockWGResponder(t *testing.T, srvPriv, clientPub [32]byte, cfg *WireGuardConfig, requireCookie bool, onData func(srvSend func([]byte), ipPkt []byte)) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srvPubSlice, err := curve25519.X25519(srvPriv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	var srvPub [32]byte
	copy(srvPub[:], srvPubSlice)
	mac1Key := blake2sHash([]byte(wgLabelMac1), srvPub[:])
	cookieKey := blake2sHash([]byte(wgLabelCookie), srvPub[:])
	var expectedCookie [16]byte
	_, _ = rand.Read(expectedCookie[:])

	var mu sync.Mutex
	var clientAddr net.Addr
	var peerIdx, localIdx uint32 = 0, 0x55667788
	var sendCounter uint64
	var sendAEAD, recvAEAD cipher.AEAD
	cookieSent := false
	seenJunkOrCPS := 0

	sendRespPkt := func(raw []byte) {
		mu.Lock()
		dst := clientAddr
		mu.Unlock()
		if dst != nil {
			_, _ = pc.WriteTo(raw, dst)
		}
	}

	srvSendData := func(ipPkt []byte) {
		mu.Lock()
		sa := sendAEAD
		pIdx := peerIdx
		cnt := sendCounter
		sendCounter++
		mu.Unlock()
		if sa == nil {
			return
		}
		paddedLen := len(ipPkt)
		if rem := paddedLen % 16; rem != 0 {
			paddedLen += 16 - rem
		}
		pkt := make([]byte, cfg.S4+16+paddedLen+16)
		body := pkt[cfg.S4:]
		h4 := cfg.H4Min
		binary.LittleEndian.PutUint32(body[0:4], h4)
		if cfg.HasReserved && h4 <= 255 {
			copy(body[1:4], cfg.Reserved[:])
		}
		binary.LittleEndian.PutUint32(body[4:8], pIdx)
		binary.LittleEndian.PutUint64(body[8:16], cnt)
		plainBuf := make([]byte, paddedLen)
		copy(plainBuf, ipPkt)
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[4:12], cnt)
		sa.Seal(body[16:16], nonce[:], plainBuf, nil)
		sendRespPkt(pkt)
	}

	done := make(chan struct{})
	go func() {
		buf := make([]byte, 4096)
		for {
			select {
			case <-done:
				return
			default:
			}
			_ = pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			n, addr, rerr := pc.ReadFrom(buf)
			if rerr != nil {
				continue
			}
			mu.Lock()
			clientAddr = addr
			mu.Unlock()
			pkt := append([]byte(nil), buf[:n]...)

			// Check Handshake Initiation.
			if len(pkt) == cfg.S1+wgHandshakeInitiationSize {
				body := append([]byte(nil), pkt[cfg.S1:]...)
				var hdrOK bool
				if cfg.HasReserved && cfg.H1Min <= 255 {
					hdrOK = body[0] == byte(cfg.H1Min) && [3]byte(body[1:4]) == cfg.Reserved
					body[1], body[2], body[3] = 0, 0, 0
				} else {
					v := binary.LittleEndian.Uint32(body[:4])
					hdrOK = v >= cfg.H1Min && v <= cfg.H1Max
				}
				if hdrOK {
					gotMac1 := blake2sMAC16(mac1Key[:], body[:116])
					if !bytes.Equal(gotMac1[:], body[116:132]) {
						t.Errorf("mock server: mac1 mismatch (Reserved must be patched AFTER mac1!)")
						continue
					}
					cIdx := binary.LittleEndian.Uint32(body[4:8])
					if requireCookie && !cookieSent {
						cookieSent = true
						// Send Cookie Reply (H3).
						cr := make([]byte, cfg.S3+wgCookieReplySize)
						cb := cr[cfg.S3:]
						binary.LittleEndian.PutUint32(cb[0:4], cfg.H3Min)
						binary.LittleEndian.PutUint32(cb[4:8], cIdx)
						_, _ = rand.Read(cb[8:32]) // 24-byte nonce
						xa, _ := chacha20poly1305.NewX(cookieKey[:])
						xa.Seal(cb[32:32], cb[8:32], expectedCookie[:], body[116:132])
						_, _ = pc.WriteTo(cr, addr)
						continue
					}
					if requireCookie {
						gotMac2 := blake2sMAC16(expectedCookie[:], body[:132])
						if !bytes.Equal(gotMac2[:], body[132:148]) {
							t.Errorf("mock server: mac2 cookie mismatch")
							continue
						}
					}

					var eiPub [32]byte
					copy(eiPub[:], body[8:40])
					c := wgChainInit
					h := blake2sHash(wgHashInit[:], srvPub[:])
					c = kdf1(c[:], eiPub[:])
					h = blake2sHash(h[:], eiPub[:])
					ss, _ := curve25519.X25519(srvPriv[:], eiPub[:])
					var k [32]byte
					c, k = kdf2(c[:], ss)
					cliPubDec, err := openWG(k, body[40:88], h[:])
					if err != nil || !bytes.Equal(cliPubDec, clientPub[:]) {
						t.Errorf("mock server: static key decrypt err=%v", err)
						continue
					}
					h = blake2sHash(h[:], body[40:88])
					ss2, _ := curve25519.X25519(srvPriv[:], cliPubDec)
					c, k = kdf2(c[:], ss2)
					if _, err := openWG(k, body[88:116], h[:]); err != nil {
						t.Errorf("mock server: timestamp decrypt err=%v", err)
						continue
					}
					h = blake2sHash(h[:], body[88:116])

					erPriv, erPub, _, _ := genTestWGKeyPair(t)
					c = kdf1(c[:], erPub[:])
					h = blake2sHash(h[:], erPub[:])
					ss3, _ := curve25519.X25519(erPriv[:], eiPub[:])
					c = kdf1(c[:], ss3)
					ss4, _ := curve25519.X25519(erPriv[:], clientPub[:])
					c = kdf1(c[:], ss4)
					psk := wgZeroPSK
					if cfg.HasPSK {
						psk = cfg.PresharedKey
					}
					var tau [32]byte
					c, tau, k = kdf3(c[:], psk[:])
					h = blake2sHash(h[:], tau[:])
					encNothing := sealWG(k, nil, h[:])

					// Initiator gets t1=send, t2=recv; responder reverses (recv=t1, send=t2).
					t1, t2 := kdf2(c[:], nil)
					rA, _ := chacha20poly1305.New(t1[:])
					sA, _ := chacha20poly1305.New(t2[:])
					mu.Lock()
					peerIdx = cIdx
					recvAEAD = rA
					sendAEAD = sA
					sendCounter = 0
					mu.Unlock()

					resp := make([]byte, cfg.S2+wgHandshakeResponseSize)
					rb := resp[cfg.S2:]
					binary.LittleEndian.PutUint32(rb[0:4], cfg.H2Min)
					if cfg.HasReserved && cfg.H2Min <= 255 {
						copy(rb[1:4], cfg.Reserved[:])
					}
					binary.LittleEndian.PutUint32(rb[4:8], localIdx)
					binary.LittleEndian.PutUint32(rb[8:12], cIdx)
					copy(rb[12:44], erPub[:])
					copy(rb[44:60], encNothing)
					_, _ = pc.WriteTo(resp, addr)
					continue
				}
			}

			// Check Transport Data.
			if len(pkt) >= cfg.S4+32 {
				body := pkt[cfg.S4:]
				mu.Lock()
				ra := recvAEAD
				lIdx := localIdx
				mu.Unlock()
				if ra != nil && binary.LittleEndian.Uint32(body[4:8]) == lIdx {
					cnt := binary.LittleEndian.Uint64(body[8:16])
					var nonce [12]byte
					binary.LittleEndian.PutUint64(nonce[4:12], cnt)
					if plain, oerr := ra.Open(nil, nonce[:], body[16:], nil); oerr == nil {
						if len(plain) > 0 && (plain[0]>>4) == 4 && len(plain) >= 20 {
							tot := int(binary.BigEndian.Uint16(plain[2:4]))
							if tot <= len(plain) && onData != nil {
								onData(srvSendData, plain[:tot])
							}
						}
						continue
					}
				}
			}

			seenJunkOrCPS++
		}
	}()

	stop := func() {
		close(done)
		_ = pc.Close()
		_ = seenJunkOrCPS
	}
	return pc.LocalAddr().String(), stop
}

func makeTestIPv4UDP(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	totLen := 20 + 8 + len(payload)
	pkt := make([]byte, totLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totLen))
	pkt[8] = 64
	pkt[9] = 17 // UDP
	s4 := srcIP.As4()
	d4 := dstIP.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	// IP header checksum
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(sum))
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func TestWireGuardHandshakeAndDataLoopback(t *testing.T) {
	cases := []struct {
		name          string
		sourceKind    string
		hasReserved   bool
		reserved      [3]byte
		jc            int
		s1, s2, s3, s4 int
		h1, h2, h3, h4 uint32
		requireCookie bool
	}{
		{
			name: "standard_wireguard", sourceKind: "wireguard",
			h1: 1, h2: 2, h3: 3, h4: 4,
		},
		{
			name: "warp_awg_reserved_and_quic_cps", sourceKind: "warp_awg",
			hasReserved: true, reserved: [3]byte{0x12, 0x34, 0x56}, jc: 3,
			h1: 1, h2: 2, h3: 3, h4: 4,
		},
		{
			name: "custom_awg_with_s1_s4_and_cookie_mac2", sourceKind: "wireguard",
			jc: 2, s1: 9, s2: 13, s3: 7, s4: 5,
			h1: 11000, h2: 22000, h3: 33000, h4: 44000,
			requireCookie: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cliPriv, cliPub, _, _ := genTestWGKeyPair(t)
			srvPriv, srvPub, _, _ := genTestWGKeyPair(t)

			cfg := &WireGuardConfig{
				Name:          tc.name,
				SourceKind:    tc.sourceKind,
				PrivateKey:    cliPriv,
				PublicKey:     cliPub,
				PeerPublicKey: srvPub,
				LocalIPv4:     netip.MustParseAddr("172.16.0.2"),
				DNSServers:    []netip.Addr{netip.MustParseAddr("1.1.1.1")},
				MTU:           1280,
				KeepaliveSec:  25,
				HasReserved:   tc.hasReserved,
				Reserved:      tc.reserved,
				Jc:            tc.jc, Jmin: 24, Jmax: 48,
				S1: tc.s1, S2: tc.s2, S3: tc.s3, S4: tc.s4,
				H1Min: tc.h1, H1Max: tc.h1,
				H2Min: tc.h2, H2Max: tc.h2,
				H3Min: tc.h3, H3Max: tc.h3,
				H4Min: tc.h4, H4Max: tc.h4,
			}

			echoedCh := make(chan []byte, 4)
			ep, stopSrv := runMockWGResponder(t, srvPriv, cliPub, cfg, tc.requireCookie, func(srvSend func([]byte), ipPkt []byte) {
				if len(ipPkt) >= 28 {
					// Echo UDP payload back with swapped src/dst IP+port.
					reply := makeTestIPv4UDP(
						netip.AddrFrom4([4]byte(ipPkt[16:20])),
						netip.AddrFrom4([4]byte(ipPkt[12:16])),
						binary.BigEndian.Uint16(ipPkt[22:24]),
						binary.BigEndian.Uint16(ipPkt[20:22]),
						ipPkt[28:],
					)
					srvSend(reply)
				}
			})
			defer stopSrv()
			cfg.Endpoint = ep

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			slot, err := ConnectWireGuardSlot(ctx, cfg)
			if err != nil {
				t.Fatalf("ConnectWireGuardSlot(%s) failed: %v", tc.name, err)
			}
			defer slot.Close()

			slot.SetNATDemux(func(pkt []byte) bool {
				echoedCh <- append([]byte(nil), pkt...)
				return true
			})

			probePkt := makeTestIPv4UDP(netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("1.1.1.1"), 40001, 53, []byte("hello-awg-tunnel"))
			if !slot.SendRawIP(probePkt) {
				t.Fatal("SendRawIP returned false")
			}

			select {
			case got := <-echoedCh:
				if !strings.HasSuffix(string(got), "hello-awg-tunnel") {
					t.Fatalf("unexpected echoed payload: %q", string(got))
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for bidirectional encrypted IP packet")
			}

			// Verify replay window rejects duplicate counter and accepts higher counter.
			slot.sessMu.RLock()
			sess := slot.curSess
			slot.sessMu.RUnlock()
			if !sess.checkAndRecordReplay(10) || sess.checkAndRecordReplay(10) {
				t.Fatal("replay window accepted duplicate counter=10")
			}
			if !sess.checkAndRecordReplay(11) {
				t.Fatal("replay window rejected advancing counter=11")
			}
		})
	}
}

func TestWireGuardExpiredSessionRejected(t *testing.T) {
	w := &WireGuardSlot{
		cfg:     &WireGuardConfig{},
		curSess: &wgSession{createdAt: time.Now().Add(-wgRejectAfterTime - time.Minute)},
	}
	err := w.sendEncryptedPayload(nil)
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired session error, got %v", err)
	}
}
