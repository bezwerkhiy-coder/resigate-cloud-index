package tunbridge

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
	"resigate/core/internal/split"
)

func TestFindBlockedCNAMETargetCatchesCloakedTracker(t *testing.T) {
	r := split.NewRouter(split.Config{
		Mode:     split.ModeSmartSplit,
		BlockAds: true,
	})

	// Build a realistic CNAME-cloaked DNS response: metrics.shop.ru -> CNAME -> track.adfox.ru -> A 198.51.100.7
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 42, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("metrics.shop.ru."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("metrics.shop.ru."),
					Type:  dnsmessage.TypeCNAME,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.CNAMEResource{
					CNAME: dnsmessage.MustNewName("track.adfox.ru."),
				},
			},
			{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("track.adfox.ru."),
					Type:  dnsmessage.TypeA,
					Class: dnsmessage.ClassINET,
					TTL:   60,
				},
				Body: &dnsmessage.AResource{A: [4]byte{198, 51, 100, 7}},
			},
		},
	}
	raw, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if target := findBlockedCNAMETarget(r, raw); target != "track.adfox.ru" {
		t.Fatalf("expected CNAME uncloaking to catch track.adfox.ru, got %q", target)
	}

	// Clean CDN CNAME (e.g. www.example.com -> edge.cdn.net) must NOT be blocked
	cleanMsg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 43, Response: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("www.example.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name:  dnsmessage.MustNewName("www.example.com."),
				Type:  dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET,
				TTL:   60,
			},
			Body: &dnsmessage.CNAMEResource{
				CNAME: dnsmessage.MustNewName("edge.example-cdn.net."),
			},
		}},
	}
	cleanRaw, _ := cleanMsg.Pack()
	if target := findBlockedCNAMETarget(r, cleanRaw); target != "" {
		t.Fatalf("expected clean CNAME to pass, got blocked %q", target)
	}
}
