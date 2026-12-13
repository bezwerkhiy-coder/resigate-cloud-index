package datachannel

import (
	"bytes"
	"errors"
	"testing"

	"resigate/core/third_party/minivpn/internal/model"
	"resigate/core/third_party/minivpn/pkg/config"
)

func TestSlidingReplayWindowAllowsUDPReorderingAndBlocksDuplicates(t *testing.T) {
	st := &dataChannelState{}

	if err := st.AcceptRemotePacketID(0); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("expected packet ID 0 rejected, got %v", err)
	}
	if err := st.AcceptRemotePacketID(10); err != nil {
		t.Fatalf("first packet 10 failed: %v", err)
	}
	// Out-of-order UDP packet 8 (within 64-packet window) must succeed!
	if err := st.AcceptRemotePacketID(8); err != nil {
		t.Fatalf("out-of-order packet 8 should be accepted, got %v", err)
	}
	// Duplicate 8 or 10 must be rejected.
	if err := st.AcceptRemotePacketID(8); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("duplicate packet 8 must fail with ErrReplayAttack, got %v", err)
	}
	if err := st.AcceptRemotePacketID(10); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("duplicate packet 10 must fail with ErrReplayAttack, got %v", err)
	}
	// Jump forward by 70 -> packet 15 is now older than 64-packet window and must fail.
	if err := st.AcceptRemotePacketID(80); err != nil {
		t.Fatalf("packet 80 failed: %v", err)
	}
	if err := st.AcceptRemotePacketID(15); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("expired packet 15 (>63 behind 80) must be rejected, got %v", err)
	}
	if err := st.AcceptRemotePacketID(17); err != nil {
		t.Fatalf("packet 17 (63 behind 80) should be accepted, got %v", err)
	}
}

func TestCachedCipherRoundTripAndShortPayloadNoPanic(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	for _, suite := range []string{"AES-128-CBC", "AES-256-CBC", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM"} {
		dc, err := newDataCipherFromCipherSuite(suite)
		if err != nil {
			t.Fatalf("suite %s init failed: %v", suite, err)
		}
		var iv []byte
		var plain []byte
		if dc.isAEAD() {
			iv = make([]byte, 12)
			plain = []byte("resigate-aead-payload")
		} else {
			iv = make([]byte, 16)
			plain = bytes.Repeat([]byte("A"), 32)
			// add PKCS7 full block padding for CBC decrypt unpad
			plain = append(plain[:16], bytes.Repeat([]byte{16}, 16)...)
		}
		for iter := 0; iter < 3; iter++ {
			ct, err := dc.encrypt(key, &plaintextData{iv: iv, plaintext: plain, aead: []byte{0x48, 0, 0, 1}})
			if err != nil {
				t.Fatalf("%s encrypt iter %d: %v", suite, iter, err)
			}
			got, err := dc.decrypt(key, &encryptedData{iv: iv, ciphertext: ct, aead: []byte{0x48, 0, 0, 1}})
			if err != nil {
				t.Fatalf("%s decrypt iter %d: %v", suite, iter, err)
			}
			if dc.isAEAD() && !bytes.Equal(got, plain) {
				t.Fatalf("%s mismatch", suite)
			}
		}

		// Short malformed payload to maybeDecompress must return error, never panic.
		st := &dataChannelState{dataCipher: dc}
		opt := &config.OpenVPNOptions{Compress: config.CompressionStub}
		if _, err := maybeDecompress([]byte{}, st, opt); err == nil {
			t.Fatalf("%s expected error on empty payload", suite)
		}
		if !dc.isAEAD() {
			if _, err := maybeDecompress([]byte{0, 0, 0, 1}, st, opt); err == nil {
				t.Fatalf("%s expected error on 4-byte stub payload", suite)
			}
		}
		_ = model.PacketID(1)
	}
}
