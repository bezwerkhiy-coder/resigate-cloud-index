package transport

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"testing"
	"time"
)

func TestParseTrojanURICaseInsensitiveAndExtendedFields(t *testing.T) {
	// 1. HTML-escaped &amp;, uppercase Host=, type=none -> tcp, alpn=http/1.1, ?ed=2048 stripped.
	raw1 := "trojan://my-pass@1.2.3.4:443?security=tls&amp;type=none&amp;Host=cdn.example.com&amp;sni=sni.example.com&amp;alpn=http/1.1,h2#DE-Fast"
	cfg1, err := ParseTrojanURI(raw1)
	if err != nil {
		t.Fatalf("ParseTrojanURI failed: %v", err)
	}
	if cfg1.TransportType != "tcp" || cfg1.Security != "tls" {
		t.Fatalf("unexpected transport/security: %s/%s", cfg1.TransportType, cfg1.Security)
	}
	if cfg1.HostHeader != "cdn.example.com" || cfg1.SNI != "sni.example.com" {
		t.Fatalf("unexpected host/sni: %s/%s", cfg1.HostHeader, cfg1.SNI)
	}
	if len(cfg1.ALPN) != 2 || cfg1.ALPN[0] != "http/1.1" || cfg1.ALPN[1] != "h2" {
		t.Fatalf("unexpected ALPN: %v", cfg1.ALPN)
	}

	// 2. WebSocket with percent-encoded path + ?ed=2048 and malformed slash host header.
	raw2 := "trojan://pass2@5.6.7.8:443?security=tls&type=ws&host=/?spam&path=%2Fws%2Fstream%3Fed%3D2048&sni=ws.example.com#WS"
	cfg2, err := ParseTrojanURI(raw2)
	if err != nil {
		t.Fatalf("ParseTrojanURI ws failed: %v", err)
	}
	if cfg2.HostHeader != "ws.example.com" {
		t.Fatalf("expected malformed host header fallback to SNI, got %q", cfg2.HostHeader)
	}
	if cfg2.Path != "/ws/stream" {
		t.Fatalf("expected cleaned WS path /ws/stream, got %q", cfg2.Path)
	}

	// 3. REALITY support with valid 32-byte pbk & sid, and rejection when pbk is missing.
	var key [32]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	pbk := base64.RawURLEncoding.EncodeToString(key[:])
	sid := hex.EncodeToString([]byte{0xab, 0xcd, 0xef, 0x01})
	raw3 := "trojan://pass3@9.9.9.9:443?security=reality&sni=www.microsoft.com&pbk=" + pbk + "&sid=" + sid + "&fp=chrome#Real"
	cfg3, err := ParseTrojanURI(raw3)
	if err != nil {
		t.Fatalf("ParseTrojanURI reality failed: %v", err)
	}
	if cfg3.Security != "reality" || cfg3.PublicKey != key || len(cfg3.ShortID) != 4 {
		t.Fatalf("unexpected reality fields: sec=%s sid=%x", cfg3.Security, cfg3.ShortID)
	}
	if _, err := ParseTrojanURI("trojan://pass4@9.9.9.9:443?security=reality&sni=example.com"); err == nil {
		t.Fatalf("expected error for reality URI missing pbk")
	}
	if _, err := ParseTrojanURI("trojan://pass5@9.9.9.9:443?security=none"); err == nil {
		t.Fatalf("expected error for unsupported security=none")
	}
}

func TestTrojanDefaultALPNCompatibleWithHTTP11AndNoALPNServers(t *testing.T) {
	runCase := func(name string, nextProtos []string, strictNoALPN bool) {
		t.Helper()
		tlsCfg := makeSelfSignedTLSConfig(t, "127.0.0.1", nextProtos)
		if strictNoALPN {
			tlsCfg.NextProtos = nil
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
		if err != nil {
			t.Fatalf("%s listen: %v", name, err)
		}
		defer ln.Close()

		srvErr := make(chan error, 1)
		go func() {
			c, aerr := ln.Accept()
			if aerr != nil {
				srvErr <- aerr
				return
			}
			defer c.Close()
			if tc, ok := c.(*tls.Conn); ok {
				if herr := tc.Handshake(); herr != nil {
					srvErr <- herr
					return
				}
			}
			// Read Trojan header: 56B hash + \r\n + cmd(1) + atyp(1=ipv4) + 4B ip + 2B port + \r\n = 66 bytes.
			var hdr [66]byte
			if _, rerr := io.ReadFull(c, hdr[:]); rerr != nil {
				srvErr <- rerr
				return
			}
			_, _ = c.Write([]byte("OK"))
			srvErr <- nil
		}()

		uri := "trojan://secret@" + ln.Addr().String() + "?security=tls&sni=127.0.0.1&allowInsecure=1#Test"
		cfg, err := ParseTrojanURI(uri)
		if err != nil {
			t.Fatalf("%s parse: %v", name, err)
		}
		slot, err := NewTrojanSlot(cfg)
		if err != nil {
			t.Fatalf("%s slot: %v", name, err)
		}
		defer slot.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := slot.DialContext(ctx, "tcp", "1.1.1.1:443")
		if err != nil {
			t.Fatalf("%s DialContext failed: %v", name, err)
		}
		defer conn.Close()
		var buf [2]byte
		if _, err := io.ReadFull(conn, buf[:]); err != nil {
			t.Fatalf("%s read reply: %v", name, err)
		}
		if string(buf[:]) != "OK" {
			t.Fatalf("%s unexpected reply: %q", name, string(buf[:]))
		}
		if err := <-srvErr; err != nil {
			t.Fatalf("%s server err: %v", name, err)
		}
	}

	runCase("http1.1-only", []string{"http/1.1"}, false)
	runCase("no-alpn", nil, true)
}
