package scanner

import (
	"fmt"
	"testing"

	"resigate/core/internal/catalog"
)

func TestPromoteWarmAndInterleaveSubnets(t *testing.T) {
	cands := []catalog.Candidate{
		{ID: "1.2.0.1:443", EntryIP: "1.2.0.1", Port: 443, Proto: "tcp"},
		{ID: "1.2.0.2:443", EntryIP: "1.2.0.2", Port: 443, Proto: "tcp"},
		{ID: "1.2.0.3:443", EntryIP: "1.2.0.3", Port: 443, Proto: "tcp"},
		{ID: "3.4.0.1:992", EntryIP: "3.4.0.1", Port: 992, Proto: "tcp"},
		{ID: "5.6.0.1:1194", EntryIP: "5.6.0.1", Port: 1194, Proto: "tcp"},
		{ID: "7.8.0.1:5555", EntryIP: "7.8.0.1", Port: 5555, Proto: "tcp"},
	}
	warm := map[string]bool{
		"7.8.0.1:5555": true,
		"3.4.0.1:992":  true,
	}
	promoteWarmAndInterleave(cands, warm, true)

	// Warm endpoints MUST be promoted to indices 0 and 1 preserving relative order.
	if cands[0].Endpoint() != "3.4.0.1:992" || cands[1].Endpoint() != "7.8.0.1:5555" {
		t.Fatalf("warm promotion failed: got [0]=%s [1]=%s", cands[0].Endpoint(), cands[1].Endpoint())
	}
	// Remaining tail should separate 1.2.x.x behind 5.6.0.1 rather than firing 3x 1.2.x.x consecutively first.
	if cands[2].EntryIP == "1.2.0.1" && cands[3].EntryIP == "1.2.0.2" {
		t.Fatalf("expected /16 subnet interleaving in tail, got %+v", cands[2:])
	}

	// Verify 24-item priority band boundary is strictly preserved (band 2 never jumps into band 1).
	big := make([]catalog.Candidate, 48)
	for i := range big {
		big[i] = catalog.Candidate{
			ID:      fmt.Sprintf("%d.%d.1.1:%d", 10+i/12, i%12, 443+(i%3)),
			EntryIP: fmt.Sprintf("%d.%d.1.1", 10+i/12, i%12),
			Port:    443 + (i % 3),
			Proto:   "tcp",
		}
	}
	promoteWarmAndInterleave(big, nil, true)
	for i := 0; i < 24; i++ {
		if big[i].EntryIP[:3] != "10." && big[i].EntryIP[:3] != "11." {
			t.Fatalf("band boundary violated at %d: %s", i, big[i].EntryIP)
		}
	}
}
