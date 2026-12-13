package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/scanner"
)

func main() {
	outPath := flag.String("out", "index_v1.json.gz", "output path for gzipped signed index")
	privHex := flag.String("privkey", os.Getenv("RESIGATE_INDEX_PRIVKEY"), "hex-encoded 64-byte Ed25519 private key")
	genKey := flag.Bool("gen-key", false, "generate a fresh Ed25519 keypair and exit")
	ttl := flag.Duration("ttl", 6*time.Hour, "index validity TTL")
	maxNodes := flag.Int("max-nodes", 100, "maximum VPNGate nodes to include")
	includeCommunity := flag.Bool("include-community", false, "also probe & include live verified VLESS/Hysteria2 community nodes")
	maxCommunity := flag.Int("max-community", 40, "maximum verified VLESS/Hysteria2 community nodes to include")
	probe := flag.Bool("probe", false, "run live TCP/tunnel probing before emitting index")
	sample := flag.Bool("sample", false, "generate deterministic smoke-test sample index offline")
	flag.Parse()

	if *genKey {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "keygen failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("PUBLIC_HEX=%s\nPRIVATE_HEX=%s\n", hex.EncodeToString(pub), hex.EncodeToString(priv))
		return
	}

	var pub ed25519.PublicKey
	var priv ed25519.PrivateKey
	if *privHex != "" {
		rawPriv, err := hex.DecodeString(*privHex)
		if err != nil || len(rawPriv) != ed25519.PrivateKeySize {
			fmt.Fprintf(os.Stderr, "invalid -privkey (expected 128 hex chars / 64 bytes)\n")
			os.Exit(1)
		}
		priv = ed25519.PrivateKey(rawPriv)
		pub = priv.Public().(ed25519.PublicKey)
	} else {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ephemeral keygen failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("EPHEMERAL_PUBKEY_HEX=%s\n", hex.EncodeToString(pub))
	}

	now := time.Now().Unix()
	idx := &catalog.SignedIndexV1{
		Version:          catalog.IndexVersion1,
		GeneratedAtUnix:  now,
		ExpiresAtUnix:    now + int64(ttl.Seconds()),
		RUBypassPackages: append([]string(nil), catalog.DefaultRUBypassPackages...),
		RUBypassPrefixes: append([]string(nil), catalog.DefaultRUBypassPrefixes...),
	}

	if *sample {
		for i := 0; i < *maxNodes; i++ {
			cc := []string{"DE", "NL", "FI", "GB", "FR", "SE", "US", "SG"}[i%8]
			tier := "GOLD"
			oracles := 5
			if i%3 == 1 {
				tier = "SILVER"
				oracles = 4
			} else if i%5 == 0 {
				tier = "FAST"
				oracles = 2
			}
			idx.Nodes = append(idx.Nodes, catalog.IndexNode{
				ID:           fmt.Sprintf("203.0.113.%d:443", (i%200)+10),
				IP:           fmt.Sprintf("203.0.113.%d", (i%200)+10),
				Port:         443,
				Proto:        "tcp",
				CC:           cc,
				Country:      cc,
				City:         "SampleCity",
				ISP:          "SampleISP",
				Tier:         tier,
				CleanOracles: oracles,
				PingMs:       45 + (i%60),
				SpeedKbps:    18000 - (i%12)*700,
				AdFreeYT:     cc == "AL" || cc == "MD",
				PKIRef:       catalog.PKIRefVPNGateDefault,
			})
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		opts := catalog.FilterOptions{
			ExcludeTsukuba:    true,
			IncludeUDP:        true,
			ExcludedCountries: []string{"RU", "CN", "IR", "KP"},
		}
		if *probe {
			nodes, _, err := scanner.Run(ctx, scanner.Config{
				Filter:        opts,
				TargetURL:     "https://www.google.com/generate_204",
				TargetSlots:   16,
				MinGoldNodes:  8,
				AllowFastTier: true,
			}, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe failed: %v\n", err)
				os.Exit(1)
			}
			for _, n := range nodes {
				if len(idx.Nodes) >= *maxNodes {
					break
				}
				idx.Nodes = append(idx.Nodes, catalog.IndexNode{
					ID:           n.Candidate.Endpoint(),
					IP:           n.Candidate.EntryIP,
					Port:         n.Candidate.Port,
					Proto:        n.Candidate.Proto,
					CC:           n.ExitCountryCC,
					Country:      n.ExitCountry,
					City:         n.ExitCity,
					ISP:          n.ExitISP,
					Tier:         n.Reputation.Tier,
					CleanOracles: n.Reputation.CleanCount,
					PingMs:       n.TargetPingMs,
					SpeedKbps:    n.SpeedKbps,
					AdFreeYT:     n.AdFreeYT,
					PKIRef:       catalog.PKIRefVPNGateDefault,
				})
			}
		} else {
			cands, _, err := catalog.Fetch(ctx, nil, opts, nil)
			if err != nil {
				fmt.Fprintf(os.Stderr, "fetch catalog failed: %v\n", err)
				os.Exit(1)
			}
			for _, c := range cands {
				if len(idx.Nodes) >= *maxNodes {
					break
				}
				idx.Nodes = append(idx.Nodes, catalog.IndexNode{
					ID:        c.ID,
					IP:        c.EntryIP,
					Port:      c.Port,
					Proto:     c.Proto,
					CC:        c.CountryShort,
					Country:   c.CountryLong,
					ISP:       c.Operator,
					PingMs:    c.CatalogPingMs,
					SpeedKbps: int(c.SpeedBps / 1000),
					PKIRef:    catalog.PKIRefVPNGateDefault,
				})
			}
		}

		if *includeCommunity && *maxCommunity > 0 {
			commCtx, commCancel := context.WithTimeout(context.Background(), 110*time.Second)
			defer commCancel()
			type feedReq struct {
				url string
				wl  bool
			}
			var feeds []feedReq
			for _, u := range catalog.DefaultCommunityFeedURLs {
				feeds = append(feeds, feedReq{u, false})
			}
			for _, u := range catalog.DefaultRUWhitelistFeedURLs {
				feeds = append(feeds, feedReq{u, true})
			}

			type feedRes struct {
				cands []catalog.ProxyCandidate
			}
			resCh := make(chan feedRes, len(feeds))
			var fwg sync.WaitGroup
			sem := make(chan struct{}, 4)
			for _, f := range feeds {
				fwg.Add(1)
				go func(req feedReq) {
					defer fwg.Done()
					select {
					case sem <- struct{}{}:
						defer func() { <-sem }()
					case <-commCtx.Done():
						return
					}
					fCtx, fCancel := context.WithTimeout(commCtx, 8*time.Second)
					body, _, ferr := catalog.FetchSubscription(fCtx, req.url, nil)
					fCancel()
					if ferr != nil || len(body) == 0 {
						return
					}
					parsed, _ := catalog.ParseSubscriptionPayload(body, req.url, false, req.wl)
					resCh <- feedRes{cands: parsed}
				}(f)
			}
			go func() {
				fwg.Wait()
				close(resCh)
			}()

			var cands []catalog.ProxyCandidate
			seen := make(map[string]struct{}, 1024)
			for fr := range resCh {
				for _, c := range fr.cands {
					k := c.DedupKey
					if k == "" {
						k = c.URI
					}
					if _, dup := seen[k]; dup {
						continue
					}
					seen[k] = struct{}{}
					cands = append(cands, c)
				}
			}
			if len(cands) > 0 {
				verified, stats := scanner.RunCommunityScan(commCtx, scanner.CommunityScanConfig{
					Candidates:        cands,
					ExcludedCountries: opts.ExcludedCountries,
					MaxAlive:          *maxCommunity,
					MaxProbes:         320,
					Concurrency:       16,
				}, nil)
				fmt.Printf("community probe: cands=%d probed=%d reachable=%d verified=%d (failDial=%d fail204=%d failSlow=%d failDNS=%d failGeo=%d)\n",
					len(cands), stats.Probed, stats.TCPReachable, stats.Verified,
					stats.FailDial, stats.Fail204, stats.FailSlow, stats.FailDNS, stats.FailGeo)
				for _, n := range verified {
					tk := "vless_xhttp"
					if n.Candidate.Proto == "HY2" || n.Candidate.Proto == "HY2-OBFS" {
						tk = "hysteria2"
					}
					idx.Nodes = append(idx.Nodes, catalog.IndexNode{
						ID:            n.Candidate.ID,
						IP:            n.Candidate.EntryIP,
						Port:          n.Candidate.Port,
						Proto:         n.Candidate.Proto,
						CC:            n.ExitCountryCC,
						Country:       n.ExitCountry,
						City:          n.ExitCity,
						ISP:           n.ExitISP,
						Tier:          "FAST",
						CleanOracles:  n.Reputation.CleanCount,
						PingMs:        n.TargetPingMs,
						SpeedKbps:     n.SpeedKbps,
						TransportKind: tk,
						URI:           n.Candidate.ProxyURI,
					})
				}
			}
		}
	}

	if err := catalog.SignIndex(idx, priv); err != nil {
		fmt.Fprintf(os.Stderr, "sign failed: %v\n", err)
		os.Exit(1)
	}
	gzBytes, err := catalog.MarshalSignedIndexGzip(idx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gzip failed: %v\n", err)
		os.Exit(1)
	}
	if _, err := catalog.VerifyAndDecodeIndex(gzBytes, []ed25519.PublicKey{pub}, now); err != nil {
		fmt.Fprintf(os.Stderr, "self-verify failed: %v\n", err)
		os.Exit(1)
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(*outPath, gzBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("OK: wrote %s (%d nodes, %d bytes gzip)\n", *outPath, len(idx.Nodes), len(gzBytes))
}
