package datachannel

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/apex/log"
	"github.com/apex/log/handlers/discard"
	"resigate/core/third_party/minivpn/internal/session"
	"resigate/core/third_party/minivpn/pkg/config"
)

func TestAEADRoundTripWithNonZeroInitialKeyID(t *testing.T) {
	cipher, err := newDataCipherFromCipherSuite("AES-256-GCM")
	if err != nil {
		t.Fatalf("newDataCipherFromCipherSuite: %v", err)
	}
	cfg := config.NewConfig(config.WithOpenVPNOptions(&config.OpenVPNOptions{
		Cipher:       "AES-256-GCM",
		Auth:         "SHA256",
		InitialKeyID: 5,
	}))
	mgr, err := session.NewManager(cfg)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if mgr.CurrentKeyID() != 5 {
		t.Fatalf("expected keyID 5, got %d", mgr.CurrentKeyID())
	}

	key := sha256.Sum256([]byte("test-aes-256-gcm-key"))
	hmacKey := sha256.Sum256([]byte("test-iv-salt"))
	var ck, hk keySlot
	copy(ck[:], key[:])
	copy(hk[:], hmacKey[:])
	st := &dataChannelState{
		dataCipher:      cipher,
		cipherKeyLocal:  ck,
		cipherKeyRemote: ck,
		hmacKeyLocal:    hk,
		hmacKeyRemote:   hk,
	}
	l := &log.Logger{Handler: discard.New(), Level: log.ErrorLevel}

	plain := []byte("hello-aead-udp-keyid-5-payload")
	wire, err := encryptAndEncodePayloadAEAD(l, plain, mgr, st)
	if err != nil {
		t.Fatalf("encryptAndEncodePayloadAEAD: %v", err)
	}
	// First byte encodes P_DATA_V1 (6 << 3 = 0x30) | keyID (5) = 0x35
	if len(wire) < 21 || wire[0] != ((6<<3)|5) {
		t.Fatalf("unexpected AEAD header byte: %#x (len=%d)", wire[0], len(wire))
	}
	// Decode strips the 1-byte opcode/key header just like packetmuxer -> datachannel does.
	dec, err := decodeEncryptedPayloadAEAD(l, wire[1:], mgr, st)
	if err != nil {
		t.Fatalf("decodeEncryptedPayloadAEAD: %v", err)
	}
	got, err := cipher.decrypt(st.cipherKeyRemote[:], dec)
	if err != nil {
		t.Fatalf("AEAD decrypt with KeyID=5 failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plaintext mismatch: got %q want %q", got, plain)
	}

	// Confirm tampering with KeyID (0 instead of 5) breaks AEAD tag verification as required.
	mgr0, _ := session.NewManager(config.NewConfig(config.WithOpenVPNOptions(&config.OpenVPNOptions{InitialKeyID: 0})))
	decWrong, err := decodeEncryptedPayloadAEAD(l, wire[1:], mgr0, st)
	if err != nil {
		t.Fatalf("decode wrong keyID setup: %v", err)
	}
	if _, err := cipher.decrypt(st.cipherKeyRemote[:], decWrong); err == nil {
		t.Fatalf("expected AEAD authentication failure when KeyID mismatches")
	}
}
