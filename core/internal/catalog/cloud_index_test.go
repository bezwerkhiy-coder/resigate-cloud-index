package catalog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"resigate/core/third_party/minivpn/pkg/config"
)

func TestSignedIndexV1RoundTripTamperExpiryAndCompactSize(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().Unix()
	idx := &SignedIndexV1{
		Version:         IndexVersion1,
		GeneratedAtUnix: now,
		ExpiresAtUnix:   now + 3600,
		RUBypassPackages: []string{"ru.custom.bank.app"},
		RUBypassPrefixes: []string{"ru.newbank"},
	}
	for i := 0; i < 100; i++ {
		idx.Nodes = append(idx.Nodes, IndexNode{
			ID:           fmt.Sprintf("198.51.100.%d:443", (i%200)+10),
			IP:           fmt.Sprintf("198.51.100.%d", (i%200)+10),
			Port:         443,
			Proto:        "tcp",
			CC:           []string{"DE", "NL", "FI", "GB", "FR"}[i%5],
			Country:      "Europe",
			City:         "City",
			ISP:          "ISP",
			Tier:         "GOLD",
			CleanOracles: 5,
			PingMs:       55,
			SpeedKbps:    14000,
			PKIRef:       PKIRefVPNGateDefault,
		})
	}
	if err := SignIndex(idx, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	gz, err := MarshalSignedIndexGzip(idx)
	if err != nil {
		t.Fatalf("marshal gzip: %v", err)
	}
	if len(gz) >= 25*1024 {
		t.Fatalf("compact gzip index exceeded 25 KB budget for 100 nodes: %d bytes", len(gz))
	}

	decoded, err := VerifyAndDecodeIndex(gz, []ed25519.PublicKey{pub}, now)
	if err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if len(decoded.Nodes) != 100 {
		t.Fatalf("expected 100 nodes, got %d", len(decoded.Nodes))
	}

	// Verify PKIRef reconstruction produces valid parseable OpenVPN config.
	cands := CandidatesFromIndex(decoded, FilterOptions{IncludeUDP: true}, nil)
	if len(cands) != 100 {
		t.Fatalf("expected 100 reconstructed candidates, got %d", len(cands))
	}
	if _, err := config.ReadConfigBytes(cands[0].OVPNRaw); err != nil {
		t.Fatalf("reconstructed OVPN failed minivpn parser: %v", err)
	}

	// Tampered signature must be rejected.
	idxBadSig := *decoded
	idxBadSig.SignatureBase64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
	badGz, _ := MarshalSignedIndexGzip(&idxBadSig)
	if _, err := VerifyAndDecodeIndex(badGz, []ed25519.PublicKey{pub}, now); err == nil {
		t.Fatal("expected tampered signature to fail verification")
	}

	// Expired index must be rejected cleanly.
	if _, err := VerifyAndDecodeIndex(gz, []ed25519.PublicKey{pub}, idx.ExpiresAtUnix+10); err == nil {
		t.Fatal("expected expired index to fail verification")
	}

	// End-to-end local file LoadSignedIndex + RU bypass merge check.
	tmpFile := filepath.Join(t.TempDir(), "index_v1.json.gz")
	if err := os.WriteFile(tmpFile, gz, 0o600); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	loaded, src, err := LoadSignedIndex(t.Context(), FilterOptions{
		IndexPath:         tmpFile,
		IndexPublicKeyHex: hex.EncodeToString(pub),
	}, filepath.Join(t.TempDir(), "cache.json.gz"))
	if err != nil || loaded == nil || src == "" {
		t.Fatalf("LoadSignedIndex failed: err=%v src=%q", err, src)
	}
	ruCfg := GetActiveRUBypassConfig()
	foundCustom := false
	for _, pkg := range ruCfg.Packages {
		if pkg == "ru.custom.bank.app" {
			foundCustom = true
			break
		}
	}
	if !foundCustom {
		t.Fatal("expected signed index RU package override to merge into GetActiveRUBypassConfig")
	}
}

func TestSignedIndexSoftStaleGraceMirrorOrderAndTamperRejection(t *testing.T) {
	if len(DefaultIndexURLs) < 2 || DefaultIndexURLs[0] == "" {
		t.Fatalf("expected >=2 default index URLs")
	}
	if DefaultIndexURLs[0] != "https://raw.githubusercontent.com/bezwerkhiy-coder/resigate-cloud-index/index-data/index_v1.json.gz" {
		t.Fatalf("expected raw.githubusercontent.com first in DefaultIndexURLs, got %q", DefaultIndexURLs[0])
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().Unix()
	// Snapshot expired 12h ago (inside 72h soft-stale grace).
	idx := &SignedIndexV1{
		Version:         IndexVersion1,
		GeneratedAtUnix: now - 18*3600,
		ExpiresAtUnix:   now - 12*3600,
		Nodes: []IndexNode{{
			ID:     "198.51.100.77:443",
			IP:     "198.51.100.77",
			Port:   443,
			Proto:  "tcp",
			CC:     "DE",
			PKIRef: PKIRefVPNGateDefault,
		}},
	}
	if err := SignIndex(idx, priv); err != nil {
		t.Fatalf("sign: %v", err)
	}
	gz, err := MarshalSignedIndexGzip(idx)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Strict verify must still reject expired snapshot.
	if _, err := VerifyAndDecodeIndex(gz, []ed25519.PublicKey{pub}, now); err == nil {
		t.Fatal("strict VerifyAndDecodeIndex must reject expired snapshot")
	}
	// Soft-stale grace (72h) must accept cryptographically valid snapshot and mark stale=true.
	dec, stale, err := VerifyAndDecodeIndexWithGrace(gz, []ed25519.PublicKey{pub}, now, CloudIndexSoftStaleGrace)
	if err != nil || !stale || dec == nil || len(dec.Nodes) != 1 {
		t.Fatalf("expected soft-stale acceptance, got stale=%v err=%v", stale, err)
	}
	// Beyond 72h grace must be rejected.
	if _, _, err := VerifyAndDecodeIndexWithGrace(gz, []ed25519.PublicKey{pub}, idx.ExpiresAtUnix+int64((73*time.Hour).Seconds()), CloudIndexSoftStaleGrace); err == nil {
		t.Fatal("expected snapshot older than 72h grace to be rejected")
	}
	// Tampered signature inside 72h grace must STILL be rejected!
	tampered := *idx
	tampered.Nodes = append([]IndexNode(nil), idx.Nodes...)
	tampered.Nodes[0].IP = "203.0.113.99"
	tamperedGz, _ := MarshalSignedIndexGzip(&tampered)
	if _, _, err := VerifyAndDecodeIndexWithGrace(tamperedGz, []ed25519.PublicKey{pub}, now, CloudIndexSoftStaleGrace); err == nil {
		t.Fatal("expected tampered snapshot inside soft-stale grace to fail Ed25519 check")
	}
}
