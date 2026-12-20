package main

import (
	"fmt"
	"testing"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
)

func TestSelectDiverseCommunityNodesCapsSinglePubKeyFarmAndBalancesProtocols(t *testing.T) {
	var verified []scanner.ProbedNode
	// 15 nodes from one REALITY pubkey farm on non-443 port with sni=cloudflare.com
	for i := 0; i < 15; i++ {
		ip := fmt.Sprintf("45.43.%d.%d", 10+i/3, 10+i)
		verified = append(verified, scanner.ProbedNode{
			Candidate: catalog.Candidate{
				ID:       fmt.Sprintf("vless:%s:52014", ip),
				EntryIP:  ip,
				Port:     52014,
				Proto:    "VLESS-VISION",
				Source:   "community",
				ProxyURI: "vless://uuid@" + ip + ":52014?security=reality&sni=cloudflare.com&pbk=JUkCK2CiHZ92Em3r49FEwQ8HXflDOnPXYWnrSmDG22s",
			},
			ExitIP:        ip,
			ExitCountryCC: "US",
			SpeedKbps:     50000 - i*100,
			TargetPingMs:  55,
		})
	}
	// Diverse EU port-443 REALITY + HY2 + Trojan nodes
	for i := 0; i < 4; i++ {
		ip := fmt.Sprintf("185.10.%d.5", 20+i)
		verified = append(verified, scanner.ProbedNode{
			Candidate: catalog.Candidate{
				ID:       fmt.Sprintf("vless:%s:443", ip),
				EntryIP:  ip,
				Port:     443,
				Proto:    "VLESS-REALITY",
				Source:   "community",
				ProxyURI: fmt.Sprintf("vless://uuid@%s:443?security=reality&sni=yahoo.com&pbk=UNIQUE_PBK_%d", ip, i),
			},
			ExitIP:        ip,
			ExitCountryCC: "DE",
			SpeedKbps:     18000,
			TargetPingMs:  40,
		})
	}
	for i := 0; i < 3; i++ {
		ip := fmt.Sprintf("195.20.%d.8", 30+i)
		verified = append(verified, scanner.ProbedNode{
			Candidate: catalog.Candidate{
				ID:       fmt.Sprintf("hy2:%s:443", ip),
				EntryIP:  ip,
				Port:     443,
				Proto:    "HY2",
				Source:   "community",
				ProxyURI: fmt.Sprintf("hy2://pw@%s:443?insecure=1", ip),
			},
			ExitIP:        ip,
			ExitCountryCC: "NL",
			SpeedKbps:     22000,
			TargetPingMs:  45,
		})
	}
	for i := 0; i < 2; i++ {
		ip := fmt.Sprintf("176.50.%d.9", 40+i)
		verified = append(verified, scanner.ProbedNode{
			Candidate: catalog.Candidate{
				ID:       fmt.Sprintf("trojan:%s:443", ip),
				EntryIP:  ip,
				Port:     443,
				Proto:    "TROJAN",
				Source:   "community",
				ProxyURI: fmt.Sprintf("trojan://pw@%s:443?security=tls", ip),
			},
			ExitIP:        ip,
			ExitCountryCC: "FI",
			SpeedKbps:     15000,
			TargetPingMs:  50,
		})
	}

	got := selectDiverseCommunityNodes(verified, 12)
	farmCnt := 0
	hy2Cnt := 0
	trojanCnt := 0
	for _, n := range got {
		if extractVlessPBK(n.Candidate.ProxyURI) == "JUkCK2CiHZ92Em3r49FEwQ8HXflDOnPXYWnrSmDG22s" {
			farmCnt++
		}
		if n.Candidate.Proto == "HY2" {
			hy2Cnt++
		}
		if n.Candidate.Proto == "TROJAN" {
			trojanCnt++
		}
	}
	if farmCnt > 4 {
		t.Fatalf("expected single REALITY pubkey farm capped <= 4, got %d", farmCnt)
	}
	if hy2Cnt == 0 || trojanCnt == 0 {
		t.Fatalf("expected both HY2 and TROJAN preserved (hy2=%d trojan=%d)", hy2Cnt, trojanCnt)
	}
}
