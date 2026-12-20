package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"resigate/core/internal/catalog"
)

func TestRollingCoreLoggerSanitizesAndRotates(t *testing.T) {
	dir := t.TempDir()
	subs := []catalog.UserSubscription{{ID: "s1", URL: "https://secret.example.com/my-sub-token"}}
	lg := newRollingCoreLogger(dir, 300, subs)
	if lg == nil {
		t.Fatalf("expected logger instance")
	}
	defer lg.Close()

	lg.Append(LogLine{
		Timestamp: time.Now().UnixMilli(),
		Level:     "INFO",
		Component: "test",
		Message:   "uri=vless://super-secret@1.2.3.4:443?pbk=XYZ sub=https://secret.example.com/my-sub-token password=pass123",
	})
	for i := 0; i < 4; i++ {
		lg.Append(LogLine{
			Timestamp: time.Now().UnixMilli(),
			Level:     "INFO",
			Component: "test",
			Message:   strings.Repeat("A", 60),
		})
	}
	tail := lg.ReadTailLines(50)
	joined := strings.Join(tail, "\n")
	if strings.Contains(joined, "super-secret") || strings.Contains(joined, "my-sub-token") || strings.Contains(joined, "pass123") {
		t.Fatalf("secret leaked into persistent core log:\n%s", joined)
	}
	if !strings.Contains(joined, "[REDACTED]") || !strings.Contains(joined, "[SUBSCRIPTION_URL_REDACTED]") {
		t.Fatalf("expected redaction markers in log:\n%s", joined)
	}
	if _, err := os.Stat(filepath.Join(dir, coreLogPrevFileName)); err != nil {
		t.Fatalf("expected rotated prev log file: %v", err)
	}
}

func TestExtractIndexCommunityCandidatesAlwaysExcludesRU(t *testing.T) {
	idx := &catalog.SignedIndexV1{
		Nodes: []catalog.IndexNode{
			{IP: "1.1.1.1", Port: 443, CC: "RU", URI: "vless://11111111-1111-1111-1111-111111111111@1.1.1.1:443?security=tls"},
			{IP: "2.2.2.2", Port: 443, CC: "DE", URI: "vless://22222222-2222-2222-2222-222222222222@2.2.2.2:443?security=tls"},
		},
	}
	// Even with empty excludedCountries, RU MUST never leak into main community pool candidates.
	got := extractIndexCommunityCandidates(idx, nil)
	if len(got) != 1 || got[0].Host != "2.2.2.2" {
		t.Fatalf("expected only DE node, got %+v", got)
	}
}
