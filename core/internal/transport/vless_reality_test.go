package transport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestVlessParseAndIsSupported(t *testing.T) {
	pbkRaw := make([]byte, 32)
	_, _ = rand.Read(pbkRaw)
	pbk := base64.RawURLEncoding.EncodeToString(pbkRaw)

	// 1. REALITY without vision flow -> supported
	u1 := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=reality&type=tcp&sni=www.microsoft.com&fp=chrome&pbk=" + pbk + "&sid=a1b2c3d4#DE-Reality"
	c1, err := ParseVlessURI(u1)
	if err != nil {
		t.Fatalf("ParseVlessURI valid reality: %v", err)
	}
	if !c1.IsSupported() {
		t.Fatalf("expected non-vision REALITY to be supported")
	}

	// 2. Vision flow (xtls-rprx-vision / vision-udp443) + httpupgrade -> supported; unknown flows rejected
	u2 := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=reality&type=tcp&flow=xtls-rprx-vision&sni=www.microsoft.com&pbk=" + pbk + "#Vision"
	c2, err := ParseVlessURI(u2)
	if err != nil {
		t.Fatalf("ParseVlessURI vision: %v", err)
	}
	if !c2.IsSupported() {
		t.Fatalf("expected xtls-rprx-vision on tcp+reality to be supported")
	}

	uBadFlow := "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?security=reality&type=tcp&flow=xtls-rprx-direct&sni=www.microsoft.com&pbk=" + pbk + "#Legacy"
	if cBad, err := ParseVlessURI(uBadFlow); err != nil || cBad.IsSupported() {
		t.Fatalf("expected unsupported legacy flow to return IsSupported()=false")
	}

	uHU := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=httpupgrade&path=/hu&sni=example.com#HU"
	if cHU, err := ParseVlessURI(uHU); err != nil || !cHU.IsSupported() {
		t.Fatalf("expected httpupgrade to be supported: err=%v", err)
	}

	// 3. gRPC serviceName -> supported
	u3 := "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=grpc&serviceName=myGun&sni=example.com#GRPC"
	c3, err := ParseVlessURI(u3)
	if err != nil {
		t.Fatalf("ParseVlessURI grpc: %v", err)
	}
	if !c3.IsSupported() || c3.ServiceName != "myGun" {
		t.Fatalf("expected grpc supported with serviceName=myGun, got supported=%v svc=%q", c3.IsSupported(), c3.ServiceName)
	}
}

func TestGRPCHunkFramingRoundTrip(t *testing.T) {
	samples := [][]byte{
		[]byte("hello vless grpc"),
		bytes.Repeat([]byte{0x42}, 512),
		{0x00, 0x01, 0xff},
	}
	var wire bytes.Buffer
	for _, s := range samples {
		wire.Write(EncodeGRPCHunkFrame(s))
	}
	for i, want := range samples {
		got, err := ReadGRPCHunkFrame(&wire)
		if err != nil {
			t.Fatalf("sample %d read err: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("sample %d mismatch: got %x want %x", i, got, want)
		}
	}
}

func findX25519KeyShare(hs []byte) []byte {
	// Walk ClientHello: type(1) len(3) ver(2) rand(32) sidLen(1) sid(32) -> offset 71
	p := 71
	if p+2 > len(hs) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2 + csLen
	if p+1 > len(hs) {
		return nil
	}
	compLen := int(hs[p])
	p += 1 + compLen
	if p+2 > len(hs) {
		return nil
	}
	extTotal := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for p+4 <= end {
		extType := binary.BigEndian.Uint16(hs[p : p+2])
		extLen := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		p += 4
		if p+extLen > end {
			break
		}
		if extType == 51 && extLen >= 2 { // key_share
			listLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
			kp := p + 2
			kEnd := kp + listLen
			if kEnd > p+extLen {
				kEnd = p + extLen
			}
			var mlkemFallback []byte
			for kp+4 <= kEnd {
				grp := binary.BigEndian.Uint16(hs[kp : kp+2])
				kLen := int(binary.BigEndian.Uint16(hs[kp+2 : kp+4]))
				kp += 4
				if kp+kLen > kEnd {
					break
				}
				if grp == 0x001d && kLen == 32 { // X25519 preferred
					return hs[kp : kp+32]
				}
				if grp == 0x11ec && kLen == 1184+32 { // X25519MLKEM768 fallback
					mlkemFallback = hs[kp+1184 : kp+1184+32]
				}
				kp += kLen
			}
			if len(mlkemFallback) == 32 {
				return mlkemFallback
			}
		}
		p += extLen
	}
	return nil
}

func TestVlessRealityClientHelloAEADAndCertVerification(t *testing.T) {
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pbk := base64.RawURLEncoding.EncodeToString(srvPriv.PublicKey().Bytes())
	shortID, _ := hex.DecodeString("a1b2c3d4")

	// 1. Verify Chrome, Firefox, and iOS uTLS fingerprints all emit valid XTLS REALITY AEAD SessionIDs!
	for _, fp := range []string{"chrome", "firefox", "ios"} {
		t.Run("fp="+fp, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			type checkRes struct {
				ok      bool
				authKey []byte
				errMsg  string
			}
			resCh := make(chan checkRes, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					resCh <- checkRes{errMsg: err.Error()}
					return
				}
				defer c.Close()
				var hdr [5]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					resCh <- checkRes{errMsg: "hdr: " + err.Error()}
					return
				}
				hs := make([]byte, int(binary.BigEndian.Uint16(hdr[3:5])))
				if _, err := io.ReadFull(c, hs); err != nil {
					resCh <- checkRes{errMsg: "hs: " + err.Error()}
					return
				}
				if len(hs) < 71 || hs[38] != 32 {
					resCh <- checkRes{errMsg: "bad ClientHello layout"}
					return
				}
				clientRand := hs[6:38]
				encSID := append([]byte(nil), hs[39:71]...)
				aad := append([]byte(nil), hs...)
				for i := 39; i < 71; i++ {
					aad[i] = 0
				}
				xPub := findX25519KeyShare(hs)
				if len(xPub) != 32 {
					resCh <- checkRes{errMsg: "missing X25519 keyshare"}
					return
				}
				peerPub, err := ecdh.X25519().NewPublicKey(xPub)
				if err != nil {
					resCh <- checkRes{errMsg: err.Error()}
					return
				}
				shared, err := srvPriv.ECDH(peerPub)
				if err != nil {
					resCh <- checkRes{errMsg: err.Error()}
					return
				}
				authKey, err := hkdf.Key(sha256.New, shared, clientRand[:20], "REALITY", 32)
				if err != nil {
					resCh <- checkRes{errMsg: err.Error()}
					return
				}
				blk, _ := aes.NewCipher(authKey)
				gcm, _ := cipher.NewGCM(blk)
				plain, err := gcm.Open(nil, clientRand[20:32], encSID, aad)
				if err != nil || len(plain) != 16 {
					resCh <- checkRes{errMsg: "aead open failed"}
					return
				}
				ts := int64(binary.BigEndian.Uint32(plain[4:8]))
				now := time.Now().Unix()
				if plain[0] != 25 || plain[1] != 3 || plain[2] != 6 || !bytes.Equal(plain[8:12], shortID) || (now-ts > 60 || ts-now > 60) {
					resCh <- checkRes{errMsg: "invalid SessionId plaintext fields"}
					return
				}
				resCh <- checkRes{ok: true, authKey: authKey}
			}()

			uri := "vless://11111111-2222-3333-4444-555555555555@" + ln.Addr().String() + "?security=reality&type=tcp&sni=www.microsoft.com&fp=" + fp + "&pbk=" + pbk + "&sid=a1b2c3d4"
			cfg, err := ParseVlessURI(uri)
			if err != nil {
				t.Fatal(err)
			}
			slot, err := NewVlessXHTTPSlot(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer slot.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, _ = slot.DialContext(ctx, "tcp", "1.1.1.1:443")

			res := <-resCh
			if !res.ok {
				t.Fatalf("REALITY ClientHello check failed: %s", res.errMsg)
			}

			// 2. Verify temporary Ed25519 REALITY cert HMAC-SHA512 passes valid cert & rejects fallback cert!
			edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "www.microsoft.com"},
				NotBefore:    time.Now().Add(-time.Hour),
				NotAfter:     time.Now().Add(time.Hour),
			}
			forgedDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, edPub, edPriv)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyRealityPeerCert([][]byte{forgedDER}, res.authKey); err == nil {
				t.Fatalf("expected non-HMAC cert to be rejected")
			}

			validDER := append([]byte(nil), forgedDER...)
			mac := hmac.New(sha512.New, res.authKey)
			mac.Write(edPub)
			copy(validDER[len(validDER)-64:], mac.Sum(nil))
			if err := verifyRealityPeerCert([][]byte{validDER}, res.authKey); err != nil {
				t.Fatalf("expected valid HMAC-SHA512 REALITY cert to pass, got: %v", err)
			}
		})
	}
}

func TestProbeWarpPathChecksAllThreeEndpointsInParallel(t *testing.T) {
	ResetWarpSkipCooldown()
	eps := []string{"162.159.198.1:443", "162.159.198.2:443", "162.159.192.1:443"}
	res := ProbeWarpPath(
		context.Background(),
		eps,
		func(ctx context.Context, ep string) error {
			if ep == "162.159.192.1:443" {
				return nil
			}
			return errors.New("udp filtered")
		},
		func(ctx context.Context, ep string) error {
			return errors.New("should not need h2")
		},
	)
	if res.Mode != WarpPathH3 || res.Endpoint != "162.159.192.1:443" {
		t.Fatalf("expected endpoint #3 H3 win, got mode=%v ep=%s reason=%s", res.Mode, res.Endpoint, res.Reason)
	}

	res2 := ProbeWarpPath(
		context.Background(),
		eps,
		func(ctx context.Context, ep string) error {
			return errors.New("all udp blocked")
		},
		func(ctx context.Context, ep string) error {
			if ep == "162.159.198.2:443" {
				return nil
			}
			return errors.New("tcp filtered")
		},
	)
	if res2.Mode != WarpPathH2 || res2.Endpoint != "162.159.198.2:443" {
		t.Fatalf("expected endpoint #2 H2 win, got mode=%v ep=%s reason=%s", res2.Mode, res2.Endpoint, res2.Reason)
	}
}
