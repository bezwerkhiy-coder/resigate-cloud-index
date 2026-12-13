package config

import (
	"errors"
	"testing"
)

func TestRejectsUnsupportedTLSAuthAndTLSCrypt(t *testing.T) {
	samples := []string{
		"client\ndev tun\nproto udp\nremote 1.2.3.4 1194\ntls-auth ta.key 1\n",
		"client\ndev tun\nproto tcp\nremote 1.2.3.4 443\n<tls-auth>\nfoo\n</tls-auth>\n",
		"client\ndev tun\nproto udp\nremote 1.2.3.4 1194\n<tls-crypt>\nbar\n</tls-crypt>\n",
	}
	for i, s := range samples {
		if _, err := ReadConfigBytes([]byte(s)); !errors.Is(err, ErrBadConfig) {
			t.Fatalf("sample %d: expected ErrBadConfig for tls-auth/tls-crypt, got %v", i, err)
		}
	}

	opt := &OpenVPNOptions{Cipher: "INVALID"}
	if got := opt.ServerOptionsString(); got != "" {
		t.Fatalf("expected empty ServerOptionsString for malformed cipher, got %q", got)
	}
}
