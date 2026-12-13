package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"resigate/core/internal/catalog"
	"resigate/core/internal/engine"
	"resigate/core/internal/scanner"
	"resigate/core/internal/split"
	"resigate/core/internal/tvremote"
)

// ovpn_proxy is the standalone CLI entrypoint supporting:
//   -probe   : runs the 4-phase 5-oracle residential scanner and prints JSON results
//   -serve   : runs the full multi-slot residential pool (127.0.0.1:17891..17898) + unified gateway (127.0.0.1:17890)
//   -watch-stdin : auto-exits immediately on stdin EOF so a parent app never leaves background zombies
func main() {
	probeMode := flag.Bool("probe", false, "Run 4-phase 5-oracle probe and emit JSON results")
	serveMode := flag.Bool("serve", false, "Serve multi-slot residential pool + unified split-tunnel/failover gateway")
	watchStdin := flag.Bool("watch-stdin", true, "Exit cleanly when stdin reaches EOF (prevents zombie process)")
	gatewayPort := flag.Int("port", 17890, "Unified HTTP/SOCKS5 gateway port")
	slotBasePort := flag.Int("slot-base-port", 17891, "Base port for individual tunnel slots (17891..17898)")
	maxSlots := flag.Int("slots", 6, "Number of concurrent in-memory OpenVPN slots (1..8)")
	allowLAN := flag.Bool("lan", false, "Bind unified gateway to 0.0.0.0 for LAN proxy sharing")
	tvPort := flag.Int("tv-remote-port", 0, "Optional LAN TV Companion Web UI port (e.g. 17899)")
	countries := flag.String("countries", "", "Comma-separated allowed ISO country codes (e.g. JP,KR,US)")
	excludeCountries := flag.String("exclude-countries", "", "Comma-separated excluded ISO country codes")
	targetURL := flag.String("target", "https://www.google.com/generate_204", "In-tunnel latency test URL")
	mode := flag.String("mode", "smart_split", "Routing mode: global | smart_split | whitelist | direct")
	dataDir := flag.String("data-dir", ".", "Directory for persistent blacklist storage")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Auto-exit on stdin EOF so parent crash/exit cleans up instantly.
	if *watchStdin {
		go func() {
			_, _ = io.Copy(io.Discard, os.Stdin)
			stop()
		}()
	}

	filter := catalog.FilterOptions{
		ExcludeTsukuba:    true,
		AllowedCountries:  splitCSV(*countries),
		ExcludedCountries: splitCSV(*excludeCountries),
	}

	if *probeMode {
		bl := catalog.NewBlacklist(*dataDir + "/blacklist.json")
		nodes, mirror, err := scanner.Run(ctx, scanner.Config{
			Filter:    filter,
			TargetURL: *targetURL,
			OnProgress: func(ev scanner.ProgressEvent) {
				fmt.Fprintf(os.Stderr, "[P%d %s] %s (%d/%d gold=%d)\n",
					ev.Phase, ev.PhaseName, ev.Message, ev.Completed, ev.Total, ev.GoldFound)
			},
		}, bl)
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe error: %v\n", err)
			os.Exit(1)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"mirror": mirror,
			"count":  len(nodes),
			"nodes":  nodes,
		})
		return
	}

	if !*serveMode {
		*serveMode = true
	}

	cfg := engine.DefaultConfig()
	cfg.DataDir = *dataDir
	cfg.GatewayPort = *gatewayPort
	cfg.SlotBasePort = *slotBasePort
	cfg.MaxSlots = *maxSlots
	cfg.AllowLANShare = *allowLAN
	cfg.TargetProbeURL = *targetURL
	cfg.Filter = filter
	cfg.Routing.Mode = split.Mode(*mode)

	eng := engine.New()
	if err := eng.Start(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "start failed: %v\n", err)
		os.Exit(1)
	}
	defer eng.Stop()

	var companion *tvremote.Server
	if *tvPort > 0 {
		companion = tvremote.New(eng)
		if u, err := companion.Start(*tvPort); err == nil {
			fmt.Fprintf(os.Stderr, "TV Companion Web UI: %s\n", u)
		}
		defer companion.Stop()
	}

	statusTicker := time.NewTicker(5 * time.Second)
	defer statusTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-statusTicker.C:
			s := eng.Snapshot()
			fmt.Fprintf(os.Stderr, "[ResiGate] %s | gateway=%s | healthy=%d/%d | failovers=%d | tx=%dB/s rx=%dB/s\n",
				s.StatusText, s.GatewayAddr, s.HealthySlots, s.MaxSlots, s.TotalFailovers, s.TxBytesPerSec, s.RxBytesPerSec)
		}
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(strings.ToUpper(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
