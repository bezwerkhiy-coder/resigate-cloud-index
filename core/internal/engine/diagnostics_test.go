package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"resigate/core/internal/split"
)

func TestExportSanitizedDiagnosticsRedactsSecretsAndRespectsBlockCachePolicy(t *testing.T) {
	eng := New()
	eng.addLog("INFO", "transport", "Added node vless://secret-uuid@1.2.3.4:443?pbk=privkey123&fp=chrome")
	eng.addLog("WARN", "transport", "Rejected hy2://user:superpass@5.6.7.8:443?obfs-password=mysecret")
	eng.addLog("ERROR", "ovpn", "Malformed key -----BEGIN PRIVATE KEY----- MIIEvgIBADANBg")

	diag := eng.ExportSanitizedDiagnostics()
	rawBytes, err := json.Marshal(diag)
	if err != nil {
		t.Fatalf("marshal diagnostics: %v", err)
	}
	raw := string(rawBytes)

	for _, forbidden := range []string{"secret-uuid", "privkey123", "superpass", "mysecret", "MIIEvgIBADANBg"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("sanitized diagnostics leaked secret %q in %s", forbidden, raw)
		}
	}
	if !strings.Contains(raw, "[REDACTED]") {
		t.Fatalf("expected redaction markers in sanitized diagnostics: %s", raw)
	}

	// Verify effectiveAutoDetectBlocks policy: OFF by default, disabled in Global and MultiHop.
	cfg := DefaultConfig()
	if effectiveAutoDetectBlocks(cfg) {
		t.Fatal("AutoDetectBlocks must default to false")
	}
	cfg.AutoDetectBlocks = true
	if !effectiveAutoDetectBlocks(cfg) {
		t.Fatal("expected effectiveAutoDetectBlocks == true in SmartSplit without MultiHop")
	}
	cfg.MultiHop = true
	if effectiveAutoDetectBlocks(cfg) {
		t.Fatal("must be disabled under MultiHop")
	}
	cfg.MultiHop = false
	cfg.Routing.Mode = split.ModeGlobal
	if effectiveAutoDetectBlocks(cfg) {
		t.Fatal("must be disabled under Global mode")
	}
}
