package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"resigate/core/internal/netbridge"
)

// Clean Cloudflare WireGuard/AWG endpoints across 162.159.192-195.*, 188.114.*, and 8.6.112.*
// mixing standard and non-standard Cloudflare UDP ports (854..7156) right from batch #1 to defeat static IP/port filters.
var DefaultWarpAWGEndpoints = []string{
	"162.159.195.1:500",
	"162.159.192.1:854",
	"188.114.96.1:2408",
	"8.6.112.224:5279",
	"162.159.195.1:878",
	"162.159.192.1:4500",
	"188.114.97.1:890",
	"8.6.112.46:903",
	"162.159.193.1:939",
	"188.114.96.2:4500",
	"8.6.112.206:3854",
	"162.159.192.2:1701",
	"188.114.98.1:987",
	"8.6.112.31:859",
	"162.159.195.2:1074",
	"188.114.99.1:7156",
	"162.159.195.1:2408",
	"162.159.192.1:2408",
	"8.6.112.113:864",
	"188.114.97.3:880",
	"8.6.112.6:2408",
	"8.6.112.10:4500",
	"188.114.97.1:500",
	"188.114.97.3:2408",
	"188.114.98.1:4500",
	"188.114.99.1:2408",
	"162.159.192.2:4500",
	"162.159.193.1:2408",
	"162.159.192.7:4500",
	"162.159.192.8:2408",
	"162.159.195.4:4500",
	"188.114.96.96:4500",
}

// Expanded Cloudflare WARP MASQUE endpoints across 162.159.192/197/198.* and non-standard ports.
var DefaultWarpEndpoints = []string{
	"162.159.198.1:443",
	"162.159.198.2:443",
	"162.159.198.1:8095",
	"162.159.198.2:8095",
	"162.159.198.1:8443",
	"162.159.198.2:4443",
	"162.159.198.1:4500",
	"162.159.198.2:1701",
	"162.159.198.1:500",
	"162.159.198.3:443",
	"162.159.198.4:8095",
	"162.159.198.5:443",
	"162.159.197.1:443",
	"162.159.197.2:8095",
	"162.159.192.1:443",
	"162.159.192.1:8095",
	"162.159.198.6:8443",
	"162.159.198.7:4443",
}

// SNIs tested during smart MASQUE fallback when default SNI is filtered.
var DefaultWarpMASQUESNIs = []string{
	"consumer-masque.cloudflareclient.com",
	"cloudflareaccess.com",
	"chatgpt.com",
	"github.com",
	"hcaptcha.com",
}

const (
	warpMASQUESNI        = "consumer-masque.cloudflareclient.com"
	warpMASQUEConnectURI = "https://cloudflareaccess.com"
	warpMASQUEProto      = "cf-connect-ip"
	warpRegAPIEndpoint   = "https://api.cloudflareclient.com/v0a2158/reg"
	warpRegAPIFallback   = "https://api.cloudflareclient.com/v0a4005/reg"
	warpDefaultWGPeerPub = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	warpSkipPausePeriod  = 60 * time.Minute
	warpDefaultMTU       = 1280
	warpAWGProbeTimeout  = 2200 * time.Millisecond
	warpH3ProbeTimeout   = 1500 * time.Millisecond
	warpH2ProbeTimeout   = 1100 * time.Millisecond

	h2SettingEnableConnectProtocol uint16 = 0x8
	h2SettingInitialWindowSize     uint16 = 0x4
)

// WarpWGAccount stores Cloudflare WARP WireGuard/AWG registration credentials locally under DataDir.
type WarpWGAccount struct {
	DeviceID        string  `json:"deviceId"`
	PrivateKeyB64   string  `json:"privateKeyB64"`
	PublicKeyB64    string  `json:"publicKeyB64"`
	PeerPublicKeyB64 string `json:"peerPublicKeyB64"`
	Token           string  `json:"token"`
	IPv4            string  `json:"ipv4"`
	ClientIDB64     string  `json:"clientIdB64"`
	Reserved        [3]byte `json:"reserved"`
	Endpoint        string  `json:"endpoint"`
	CreatedUnix     int64   `json:"createdUnix"`
}

// WarpAccount holds Cloudflare MASQUE P-256 registration credentials cached locally under DataDir.
type WarpAccount struct {
	AccountVersion   int    `json:"accountVersion"`
	DeviceID         string `json:"deviceId"`
	PrivateKeyB64    string `json:"privateKeyB64"`
	PublicKeyB64     string `json:"publicKeyB64"`
	PeerPublicKeyB64 string `json:"peerPublicKeyB64,omitempty"`
	Token            string `json:"token"`
	IPv4             string `json:"ipv4"`
	Endpoint         string `json:"endpoint"`
	CreatedUnix      int64  `json:"createdUnix"`
}

// WarpPathMode represents the probed reachability tier for WARP: WireGuard-AWG, MASQUE H3, MASQUE H2, or skipped.
type WarpPathMode int

const (
	WarpPathSkip WarpPathMode = iota
	WarpPathAWG
	WarpPathH3
	WarpPathH2
)

func (m WarpPathMode) String() string {
	switch m {
	case WarpPathAWG:
		return "WARP-AWG"
	case WarpPathH3:
		return "WARP-H3"
	case WarpPathH2:
		return "WARP-H2"
	default:
		return "SKIP"
	}
}

// WarpProbeResult records the bounded WARP reachability verdict (including winning endpoint and SNI).
type WarpProbeResult struct {
	Mode      WarpPathMode
	Endpoint  string
	SNI       string
	RTTMs     int
	ViaPool   bool
	SkipUntil time.Time
	Reason    string
}

var (
	warpSkipMu       sync.Mutex
	warpSkipUntil    time.Time
	warpDirectUntil  time.Time
)

// IsWarpSkipped returns true if a recent probe observed full Cloudflare blockage (60m backoff).
func IsWarpSkipped(now time.Time) bool {
	warpSkipMu.Lock()
	until := warpSkipUntil
	warpSkipMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

// IsWarpDirectSkipped returns true when direct Cloudflare WARP endpoints (AWG + MASQUE) are in cooldown.
// Relayed Tier-4 tunnels over our VPN pool NEVER clear this cooldown.
func IsWarpDirectSkipped(now time.Time) bool {
	warpSkipMu.Lock()
	until := warpDirectUntil
	warpSkipMu.Unlock()
	return !until.IsZero() && now.Before(until)
}

// ResetWarpSkipCooldown clears any negative probe backoff (useful on explicit network switch / deep wake).
func ResetWarpSkipCooldown() {
	warpSkipMu.Lock()
	warpSkipUntil = time.Time{}
	warpDirectUntil = time.Time{}
	warpSkipMu.Unlock()
}

// SetWarpSkipCooldown records a 60-minute cooldown after direct WARP tiers (AWG + H3 + H2) fail.
func SetWarpSkipCooldown(now time.Time) time.Time {
	until := now.Add(warpSkipPausePeriod)
	warpSkipMu.Lock()
	warpSkipUntil = until
	warpDirectUntil = until
	warpSkipMu.Unlock()
	return until
}

// DeleteWarpCachedAccounts removes cached WARP WireGuard and MASQUE credential files so
// the next bootstrap generates a brand-new Cloudflare registration when an active WARP drops.
func DeleteWarpCachedAccounts(dataDir string) {
	if strings.TrimSpace(dataDir) == "" {
		return
	}
	for _, name := range []string{"warp_wg_account.json", "warp_account.json", "warp_accounts_pool.json"} {
		if err := os.Remove(filepath.Join(dataDir, name)); err != nil && !os.IsNotExist(err) {
			_ = err
		}
	}
}

// LoadOrRegisterWarpWGAccountPool loads or registers up to wantCount (max 3) independent Cloudflare WARP
// WireGuard accounts persisted in poolPath so multi-WARP slots and failovers never share one stale key.
func LoadOrRegisterWarpWGAccountPool(
	ctx context.Context,
	poolPath string,
	wantCount int,
	dialFn func(context.Context, string, string) (net.Conn, error),
) []*WarpWGAccount {
	if wantCount <= 0 {
		wantCount = 1
	}
	if wantCount > 3 {
		wantCount = 3
	}
	var pool []*WarpWGAccount
	if poolPath != "" {
		if raw, err := os.ReadFile(poolPath); err == nil {
			var loaded []*WarpWGAccount
			if json.Unmarshal(raw, &loaded) == nil {
				for _, acc := range loaded {
					if acc != nil && acc.DeviceID != "" && acc.PrivateKeyB64 != "" && acc.PeerPublicKeyB64 != "" {
						pool = append(pool, acc)
					}
				}
			}
		}
	}
	dirty := false
	for len(pool) < wantCount && ctx.Err() == nil {
		rCtx, cancel := context.WithTimeout(ctx, 7*time.Second)
		acc, err := RegisterWarpWGDevice(rCtx, dialFn)
		cancel()
		if err != nil || acc == nil {
			break
		}
		pool = append(pool, acc)
		dirty = true
	}
	if dirty && poolPath != "" && len(pool) > 0 {
		_ = os.MkdirAll(filepath.Dir(poolPath), 0o755)
		if b, err := json.MarshalIndent(pool, "", "  "); err == nil {
			_ = os.WriteFile(poolPath, b, 0o600)
		}
	}
	return pool
}

// ProbeWarpCleanEndpoints runs a quick bounded TCP/TLS reachability scan across Cloudflare WARP endpoints
// and returns up to maxOut fastest reachable endpoints prioritizing distinct /16 prefixes.
func ProbeWarpCleanEndpoints(ctx context.Context, endpoints []string, maxOut int) []string {
	if len(endpoints) == 0 {
		endpoints = DefaultWarpEndpoints
	}
	if maxOut <= 0 {
		maxOut = 12
	}
	type epRes struct {
		ep    string
		rttMs int
	}
	pCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	defer cancel()

	var mu sync.Mutex
	var hits []epRes
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, ep := range endpoints {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-pCtx.Done():
				return
			}
			t0 := time.Now()
			d := net.Dialer{Timeout: 1300 * time.Millisecond}
			c, err := d.DialContext(pCtx, "tcp", target)
			if err != nil {
				return
			}
			_ = c.Close()
			ms := int(time.Since(t0).Milliseconds())
			if ms <= 0 {
				ms = 1
			}
			mu.Lock()
			hits = append(hits, epRes{ep: target, rttMs: ms})
			mu.Unlock()
		}(ep)
	}
	wg.Wait()
	if len(hits) == 0 {
		return nil
	}
	// Sort fastest first, then pick distinct /16 prefixes first before filling remaining slots.
	for i := 0; i < len(hits); i++ {
		for j := i + 1; j < len(hits); j++ {
			if hits[j].rttMs < hits[i].rttMs {
				hits[i], hits[j] = hits[j], hits[i]
			}
		}
	}
	out := make([]string, 0, min(len(hits), maxOut))
	used16 := make(map[string]bool, 8)
	picked := make([]bool, len(hits))
	for i, h := range hits {
		if len(out) >= maxOut {
			break
		}
		if host, _, err := net.SplitHostPort(h.ep); err == nil {
			if a, perr := netip.ParseAddr(host); perr == nil && a.Is4() {
				b := a.As4()
				k := fmt.Sprintf("%d.%d", b[0], b[1])
				if !used16[k] {
					used16[k] = true
					picked[i] = true
					out = append(out, h.ep)
				}
			}
		}
	}
	for i, h := range hits {
		if len(out) >= maxOut {
			break
		}
		if !picked[i] {
			out = append(out, h.ep)
		}
	}
	return out
}

// PrioritizeWarpEndpoints returns a copy of base with endpoints listed in demote shifted
// to the tail in preserved order, avoiding recently failed endpoints on first batch retries.
func PrioritizeWarpEndpoints(base, demote []string) []string {
	if len(base) == 0 {
		return nil
	}
	if len(demote) == 0 {
		return append([]string(nil), base...)
	}
	bad := make(map[string]struct{}, len(demote))
	for _, ep := range demote {
		if e := strings.TrimSpace(ep); e != "" {
			bad[e] = struct{}{}
		}
	}
	preferred := make([]string, 0, len(base))
	tailed := make([]string, 0, len(demote))
	for _, ep := range base {
		if _, isBad := bad[ep]; isBad {
			tailed = append(tailed, ep)
		} else {
			preferred = append(preferred, ep)
		}
	}
	return append(preferred, tailed...)
}

type cfRegResponse struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
			} `json:"endpoint"`
		} `json:"peers"`
	} `json:"config"`
}

// LoadOrRegisterWarpWGAccount reads cached X25519 WARP WG credentials or registers a fresh device.
func LoadOrRegisterWarpWGAccount(ctx context.Context, cachePath string, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpWGAccount, error) {
	if cachePath != "" {
		if raw, err := os.ReadFile(cachePath); err == nil {
			var acc WarpWGAccount
			if json.Unmarshal(raw, &acc) == nil && acc.DeviceID != "" && acc.PrivateKeyB64 != "" && acc.PeerPublicKeyB64 != "" {
				return &acc, nil
			}
		}
	}
	acc, err := RegisterWarpWGDevice(ctx, dialFn)
	if err != nil {
		return nil, err
	}
	if cachePath != "" {
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
		if b, merr := json.MarshalIndent(acc, "", "  "); merr == nil {
			_ = os.WriteFile(cachePath, b, 0o600)
		}
	}
	return acc, nil
}

// RegisterWarpWGDevice generates a real Curve25519 keypair and registers a free Cloudflare WARP WireGuard device.
func RegisterWarpWGDevice(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpWGAccount, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	privB64 := base64.StdEncoding.EncodeToString(priv[:])
	pubB64 := base64.StdEncoding.EncodeToString(pubSlice)

	regResp, err := cfAPIPostReg(ctx, dialFn, pubB64)
	if err != nil {
		return nil, err
	}
	v4 := regResp.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	peerPub := warpDefaultWGPeerPub
	ep := DefaultWarpAWGEndpoints[0]
	if len(regResp.Config.Peers) > 0 {
		if pk := strings.TrimSpace(regResp.Config.Peers[0].PublicKey); pk != "" {
			peerPub = pk
		}
		if e := strings.TrimSpace(regResp.Config.Peers[0].Endpoint.V4); e != "" {
			ep = e
		}
	}
	var reserved [3]byte
	if rawCID, err := decodeFlexibleBase64(strings.TrimSpace(regResp.Config.ClientID)); err == nil && len(rawCID) >= 3 {
		copy(reserved[:], rawCID[:3])
	} else if addr, err := netip.ParseAddr(strings.SplitN(v4, "/", 2)[0]); err == nil && addr.Is4() {
		b4 := addr.As4()
		reserved = [3]byte{b4[1], b4[2], b4[3]}
	}
	return &WarpWGAccount{
		DeviceID:         regResp.ID,
		PrivateKeyB64:    privB64,
		PublicKeyB64:     pubB64,
		PeerPublicKeyB64: peerPub,
		Token:            regResp.Token,
		IPv4:             v4,
		ClientIDB64:      regResp.Config.ClientID,
		Reserved:         reserved,
		Endpoint:         ep,
		CreatedUnix:      time.Now().Unix(),
	}, nil
}

// BuildWarpAWGConfig constructs a Cloudflare-compatible AmneziaWG config from a registered WG account
// (standard WireGuard headers S1..S4=0, H1..H4=1..4 + client_id reserved[3] + QUIC Initial I1 + Jc junk).
func BuildWarpAWGConfig(acc *WarpWGAccount, endpoint string, dnsServers []netip.Addr) (*WireGuardConfig, error) {
	if acc == nil || acc.PrivateKeyB64 == "" {
		return nil, errors.New("missing warp wireguard account")
	}
	priv, err := decodeWGKey32(acc.PrivateKeyB64)
	if err != nil {
		return nil, err
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pubSlice, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var pub [32]byte
	copy(pub[:], pubSlice)

	peerPubB64 := acc.PeerPublicKeyB64
	if peerPubB64 == "" {
		peerPubB64 = warpDefaultWGPeerPub
	}
	peerPub, err := decodeWGKey32(peerPubB64)
	if err != nil {
		return nil, err
	}

	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		ep = acc.Endpoint
	}
	if ep == "" {
		ep = DefaultWarpAWGEndpoints[0]
	}

	localIP := netip.MustParseAddr("172.16.0.2")
	if acc.IPv4 != "" {
		if parsed, perr := netip.ParseAddr(strings.SplitN(acc.IPv4, "/", 2)[0]); perr == nil && parsed.Unmap().Is4() {
			localIP = parsed.Unmap()
		}
	}
	if len(dnsServers) == 0 {
		dnsServers = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}
	}

	return &WireGuardConfig{
		Name:          "WARP-AWG",
		SourceKind:    "warp_awg",
		PrivateKey:    priv,
		PublicKey:     pub,
		PeerPublicKey: peerPub,
		LocalIPv4:     localIP,
		DNSServers:    append([]netip.Addr(nil), dnsServers...),
		MTU:           warpDefaultMTU,
		Endpoint:      ep,
		KeepaliveSec:  25,
		HasReserved:   true,
		Reserved:      acc.Reserved,
		Jc:            3,
		Jmin:          32,
		Jmax:          84,
		H1Min:         1, H1Max: 1,
		H2Min:         2, H2Max: 2,
		H3Min:         3, H3Max: 3,
		H4Min:         4, H4Max: 4,
	}, nil
}

// ProbeWarpAWG races clean Cloudflare WireGuard endpoints in polite batches of 4,
// sending AmneziaWG CPS+junk priming and full Noise_IKpsk2 handshakes. Returns the first connected slot!
func ProbeWarpAWG(
	ctx context.Context,
	acc *WarpWGAccount,
	endpoints []string,
	dnsServers []netip.Addr,
) (*WireGuardSlot, WarpProbeResult) {
	if len(endpoints) == 0 {
		endpoints = DefaultWarpAWGEndpoints
	}
	const batchSize = 4
	for start := 0; start < len(endpoints); start += batchSize {
		if ctx.Err() != nil {
			break
		}
		end := start + batchSize
		if end > len(endpoints) {
			end = len(endpoints)
		}
		batch := endpoints[start:end]
		type awgOutcome struct {
			slot  *WireGuardSlot
			ep    string
			rttMs int
			err   error
		}
		bCtx, bCancel := context.WithTimeout(ctx, warpAWGProbeTimeout)
		ch := make(chan awgOutcome, len(batch))
		for _, ep := range batch {
			go func(target string) {
				t0 := time.Now()
				cfg, err := BuildWarpAWGConfig(acc, target, dnsServers)
				if err != nil {
					ch <- awgOutcome{ep: target, err: err}
					return
				}
				slot, err := ConnectWireGuardSlot(bCtx, cfg)
				ch <- awgOutcome{
					slot:  slot,
					ep:    target,
					rttMs: max(1, int(time.Since(t0).Milliseconds())),
					err:   err,
				}
			}(ep)
		}

		var winner *awgOutcome
		for i := 0; i < len(batch); i++ {
			res := <-ch
			if res.err == nil && res.slot != nil {
				if winner == nil {
					wCopy := res
					winner = &wCopy
					bCancel()
				} else {
					_ = res.slot.Close()
				}
			}
		}
		bCancel()
		if winner != nil {
			ResetWarpSkipCooldown()
			return winner.slot, WarpProbeResult{
				Mode:     WarpPathAWG,
				Endpoint: winner.ep,
				RTTMs:    winner.rttMs,
				Reason:   fmt.Sprintf("WARP-AWG рукопожатие пройдено (%s, %d мс)", winner.ep, winner.rttMs),
			}
		}
	}
	return nil, WarpProbeResult{
		Mode:   WarpPathSkip,
		Reason: fmt.Sprintf("WARP-AWG заблокирован на %d CF-эндпоинтах", len(endpoints)),
	}
}

// ProbeWarpAWGViaDialer establishes a native Cloudflare WARP WireGuard tunnel through a non-WARP
// pool UDP dialer (Tier 4 fallback when ISP blocks direct Cloudflare IP ranges). Uses compact MTU=1240
// and clean standard WireGuard frames (no inner QUIC-CPS junk) across 4 top CF WireGuard endpoints.
func ProbeWarpAWGViaDialer(
	ctx context.Context,
	acc *WarpWGAccount,
	dnsServers []netip.Addr,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*WireGuardSlot, WarpProbeResult) {
	if acc == nil || dialFn == nil {
		return nil, WarpProbeResult{Mode: WarpPathSkip, ViaPool: true, Reason: "нет WARP-аккаунта или не-WARP UDP-слота"}
	}
	relayEPs := []string{
		"162.159.195.1:2408",
		"162.159.192.1:2408",
		"162.159.195.1:500",
		"162.159.192.1:4500",
	}
	type awgOutcome struct {
		slot  *WireGuardSlot
		ep    string
		rttMs int
		err   error
	}
	bCtx, bCancel := context.WithTimeout(ctx, 4800*time.Millisecond)
	defer bCancel()
	ch := make(chan awgOutcome, len(relayEPs))
	for _, ep := range relayEPs {
		go func(target string) {
			t0 := time.Now()
			cfg, err := BuildWarpAWGConfig(acc, target, dnsServers)
			if err != nil {
				ch <- awgOutcome{ep: target, err: err}
				return
			}
			cfg.MTU = 1240
			cfg.Jc = 0
			cfg.SkipObfs = true
			slot, err := ConnectWireGuardSlotWithDialer(bCtx, cfg, dialFn)
			ch <- awgOutcome{
				slot:  slot,
				ep:    target,
				rttMs: max(1, int(time.Since(t0).Milliseconds())),
				err:   err,
			}
		}(ep)
	}
	var winner *awgOutcome
	var firstErr error
	for i := 0; i < len(relayEPs); i++ {
		res := <-ch
		if res.err == nil && res.slot != nil {
			if winner == nil {
				wCopy := res
				winner = &wCopy
				bCancel()
			} else {
				_ = res.slot.Close()
			}
		} else if res.err != nil && firstErr == nil {
			firstErr = res.err
		}
	}
	if winner != nil {
		// Do NOT reset direct Cloudflare cooldown: Tier 4 succeeded *through* the VPN pool, not directly!
		return winner.slot, WarpProbeResult{
			Mode:     WarpPathAWG,
			Endpoint: winner.ep,
			RTTMs:    winner.rttMs,
			ViaPool:  true,
			Reason:   fmt.Sprintf("WARP-AWG через VPN-пул (UDP) поднят (%s, %d мс)", winner.ep, winner.rttMs),
		}
	}
	reason := "WARP-AWG через пул (UDP) не ответил"
	if firstErr != nil {
		reason = fmt.Sprintf("WARP-AWG через пул (UDP): %v", firstErr)
	}
	return nil, WarpProbeResult{
		Mode:    WarpPathSkip,
		ViaPool: true,
		Reason:  reason,
	}
}

// LoadOrRegisterWarpAccount reads cached v2 P-256 MASQUE credentials or executes authentic 2-step registration/enrollment.
func LoadOrRegisterWarpAccount(ctx context.Context, cachePath string, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpAccount, error) {
	if cachePath != "" {
		if raw, err := os.ReadFile(cachePath); err == nil {
			var acc WarpAccount
			if json.Unmarshal(raw, &acc) == nil && acc.AccountVersion >= 2 && acc.DeviceID != "" && acc.PrivateKeyB64 != "" {
				return &acc, nil
			}
		}
	}
	acc, err := RegisterWarpDevice(ctx, dialFn)
	if err != nil {
		return nil, err
	}
	if cachePath != "" {
		_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
		if b, merr := json.MarshalIndent(acc, "", "  "); merr == nil {
			_ = os.WriteFile(cachePath, b, 0o600)
		}
	}
	return acc, nil
}

// RegisterWarpDevice executes authentic Cloudflare WARP MASQUE onboarding:
// Step 1: POST /v0a2158/reg with ephemeral X25519 key to acquire device ID + bearer token.
// Step 2: PATCH /v0a2158/reg/{id} with secp256r1 SPKI public key & tunnel_type="masque" (usque EnrollKey flow).
func RegisterWarpDevice(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error)) (*WarpAccount, error) {
	var xPriv [32]byte
	if _, err := rand.Read(xPriv[:]); err != nil {
		return nil, err
	}
	xPriv[0] &= 248
	xPriv[31] = (xPriv[31] & 127) | 64
	xPub, err := curve25519.X25519(xPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	regResp, err := cfAPIPostReg(ctx, dialFn, base64.StdEncoding.EncodeToString(xPub))
	if err != nil {
		return nil, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(spki)
	privB64 := base64.StdEncoding.EncodeToString(pkcs8)

	patchResp, err := cfAPIEnrollMasque(ctx, dialFn, regResp.ID, regResp.Token, pubB64)
	if err != nil {
		return nil, err
	}
	if patchResp != nil && patchResp.ID != "" {
		regResp = patchResp
	}

	v4 := regResp.Config.Interface.Addresses.V4
	if v4 == "" {
		v4 = "172.16.0.2"
	}
	ep := DefaultWarpEndpoints[0]
	peerPub := ""
	if len(regResp.Config.Peers) > 0 {
		if regResp.Config.Peers[0].Endpoint.V4 != "" {
			ep = regResp.Config.Peers[0].Endpoint.V4
		}
		peerPub = strings.TrimSpace(regResp.Config.Peers[0].PublicKey)
	}
	return &WarpAccount{
		AccountVersion:   2,
		DeviceID:         regResp.ID,
		PrivateKeyB64:    privB64,
		PublicKeyB64:     pubB64,
		PeerPublicKeyB64: peerPub,
		Token:            regResp.Token,
		IPv4:             v4,
		Endpoint:         ep,
		CreatedUnix:      time.Now().Unix(),
	}, nil
}

func makeCFHTTPClient(dialFn func(context.Context, string, string) (net.Conn, error)) *http.Client {
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
			return netbridge.DirectDialContext(dCtx, 5*time.Second, 20*time.Second, network, address)
		},
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   true,
	}
	if dialFn != nil {
		tr.DialContext = dialFn
	}
	return &http.Client{Timeout: 8 * time.Second, Transport: tr}
}

func cfAPIPostReg(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), keyB64 string) (*cfRegResponse, error) {
	payload, _ := json.Marshal(map[string]any{
		"key":        keyB64,
		"install_id": "",
		"fcm_token":  "",
		"tos":        time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"type":       "Android",
		"model":      "ResiGate",
		"locale":     "en_US",
	})
	client := makeCFHTTPClient(dialFn)
	var lastErr error
	for _, apiURL := range []string{warpRegAPIEndpoint, warpRegAPIFallback} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(payload))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("User-Agent", "okhttp/4.12.0")
		req.Header.Set("CF-Client-Version", "a-6.30-3596")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("warp register failed: %w", err)
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("warp register status %d", resp.StatusCode)
			continue
		}
		var regResp cfRegResponse
		if err := json.Unmarshal(body, &regResp); err != nil {
			lastErr = fmt.Errorf("warp register decode: %w", err)
			continue
		}
		if regResp.ID == "" {
			lastErr = errors.New("warp register returned empty id")
			continue
		}
		return &regResp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("warp register failed")
	}
	return nil, lastErr
}

func cfAPIEnrollMasque(ctx context.Context, dialFn func(context.Context, string, string) (net.Conn, error), deviceID, token, pubSPKIB64 string) (*cfRegResponse, error) {
	payload, _ := json.Marshal(map[string]any{
		"key":         pubSPKIB64,
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
		"name":        "ResiGate",
	})
	client := makeCFHTTPClient(dialFn)
	var lastErr error
	for _, apiBase := range []string{warpRegAPIEndpoint, warpRegAPIFallback} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPatch, apiBase+"/"+deviceID, bytes.NewReader(payload))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("User-Agent", "okhttp/4.12.0")
		req.Header.Set("CF-Client-Version", "a-6.30-3596")

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("warp masque enroll failed: %w", err)
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		_ = resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("warp masque enroll status %d", resp.StatusCode)
			continue
		}
		var regResp cfRegResponse
		if json.Unmarshal(body, &regResp) == nil && regResp.ID != "" {
			return &regResp, nil
		}
		return nil, nil
	}
	if lastErr == nil {
		lastErr = errors.New("warp masque enroll failed")
	}
	return nil, lastErr
}

// ProbeWarpPath runs the fast parallel Cloudflare availability test across supplied endpoints in bounded batches of 4:
//   Phase 1: HTTP/3 QUIC race; first winner returns immediately.
//   Phase 2: uTLS HTTP/2 fallback race.
//   Phase 3: if all endpoints fail both H3 and H2, set 15-minute cooldown and return WarpPathSkip.
func ProbeWarpPath(
	ctx context.Context,
	endpoints []string,
	probeH3 func(context.Context, string) error,
	probeH2 func(context.Context, string) error,
) WarpProbeResult {
	if len(endpoints) == 0 {
		endpoints = DefaultWarpEndpoints
	}
	if probeH3 == nil {
		probeH3 = defaultWarpH3Probe
	}
	if probeH2 == nil {
		probeH2 = defaultWarpH2Probe
	}

	type raceOutcome struct {
		ep    string
		rttMs int
		err   error
	}
	raceBatches := func(timeout time.Duration, fn func(context.Context, string) error) (raceOutcome, string) {
		const batchSize = 4
		var firstErr string
		for start := 0; start < len(endpoints); start += batchSize {
			if ctx.Err() != nil {
				break
			}
			end := start + batchSize
			if end > len(endpoints) {
				end = len(endpoints)
			}
			batch := endpoints[start:end]
			rCtx, rCancel := context.WithTimeout(ctx, timeout)
			ch := make(chan raceOutcome, len(batch))
			for _, ep := range batch {
				go func(target string) {
					t0 := time.Now()
					err := fn(rCtx, target)
					ch <- raceOutcome{ep: target, rttMs: int(time.Since(t0).Milliseconds()), err: err}
				}(ep)
			}
			var win *raceOutcome
			for i := 0; i < len(batch); i++ {
				res := <-ch
				if res.err == nil && win == nil {
					wc := res
					win = &wc
					rCancel()
				} else if res.err != nil && firstErr == "" {
					firstErr = fmt.Sprintf("%s: %v", res.ep, res.err)
				}
			}
			rCancel()
			if win != nil {
				return *win, ""
			}
		}
		return raceOutcome{}, firstErr
	}

	// Phase 1: Bounded HTTP/3 QUIC race across all endpoints.
	if win, _ := raceBatches(warpH3ProbeTimeout, probeH3); win.ep != "" {
		ResetWarpSkipCooldown()
		return WarpProbeResult{
			Mode:     WarpPathH3,
			Endpoint: win.ep,
			SNI:      warpMASQUESNI,
			RTTMs:    win.rttMs,
			Reason:   fmt.Sprintf("MASQUE HTTP/3 доступен (%s, %d мс)", win.ep, win.rttMs),
		}
	}
	if ctx.Err() != nil {
		return WarpProbeResult{
			Mode:     WarpPathSkip,
			Endpoint: endpoints[0],
			Reason:   "проверка WARP отменена",
		}
	}

	// Phase 2: Bounded HTTP/2 TCP fallback race across all endpoints.
	if win, _ := raceBatches(warpH2ProbeTimeout, probeH2); win.ep != "" {
		ResetWarpSkipCooldown()
		return WarpProbeResult{
			Mode:     WarpPathH2,
			Endpoint: win.ep,
			SNI:      warpMASQUESNI,
			RTTMs:    win.rttMs,
			Reason:   fmt.Sprintf("HTTP/2 fallback доступен (%s, %d мс; UDP/QUIC режется)", win.ep, win.rttMs),
		}
	}

	until := SetWarpSkipCooldown(time.Now())
	return WarpProbeResult{
		Mode:      WarpPathSkip,
		Endpoint:  endpoints[0],
		SkipUntil: until,
		Reason:    fmt.Sprintf("Cloudflare заблокирован на всех %d эндпоинтах (H3 и H2); пауза %d мин", len(endpoints), int(warpSkipPausePeriod.Minutes())),
	}
}

// ProbeWarpMASQUESmart probes MASQUE across expanded endpoints/ports and, if consumer SNI is blocked,
// tests alternative masked SNIs (e.g. cloudflareaccess.com, chatgpt.com, github.com) on top endpoints.
func ProbeWarpMASQUESmart(ctx context.Context, endpoints []string, snis []string) WarpProbeResult {
	if len(endpoints) == 0 {
		endpoints = DefaultWarpEndpoints
	}
	if len(snis) == 0 {
		snis = DefaultWarpMASQUESNIs
	}
	// Primary SNI across full endpoint list.
	primarySNI := snis[0]
	res := ProbeWarpPath(ctx, endpoints,
		func(pCtx context.Context, ep string) error { return defaultWarpH3ProbeSNI(pCtx, ep, primarySNI) },
		func(pCtx context.Context, ep string) error { return defaultWarpH2ProbeSNI(pCtx, ep, primarySNI) },
	)
	if res.Mode != WarpPathSkip || ctx.Err() != nil {
		res.SNI = primarySNI
		return res
	}
	// Clear premature cooldown while testing masked SNIs on top endpoints (:443, :8095, :8443).
	ResetWarpSkipCooldown()
	topEps := endpoints
	if len(topEps) > 6 {
		topEps = topEps[:6]
	}
	for _, sni := range snis[1:] {
		if ctx.Err() != nil {
			break
		}
		altRes := ProbeWarpPath(ctx, topEps,
			func(pCtx context.Context, ep string) error { return defaultWarpH3ProbeSNI(pCtx, ep, sni) },
			func(pCtx context.Context, ep string) error { return defaultWarpH2ProbeSNI(pCtx, ep, sni) },
		)
		if altRes.Mode != WarpPathSkip {
			altRes.SNI = sni
			altRes.Reason = fmt.Sprintf("%s (SNI=%s)", altRes.Reason, sni)
			return altRes
		}
		ResetWarpSkipCooldown()
	}
	if ctx.Err() != nil {
		return WarpProbeResult{
			Mode:     WarpPathSkip,
			Endpoint: endpoints[0],
			Reason:   "проверка MASQUE отменена/таймаут",
		}
	}
	until := SetWarpSkipCooldown(time.Now())
	return WarpProbeResult{
		Mode:      WarpPathSkip,
		Endpoint:  endpoints[0],
		SkipUntil: until,
		Reason:    fmt.Sprintf("MASQUE заблокирован на %d эндпоинтах и %d SNI; пауза 60 мин", len(endpoints), len(snis)),
	}
}

func defaultWarpH3Probe(ctx context.Context, endpoint string) error {
	return defaultWarpH3ProbeSNI(ctx, endpoint, warpMASQUESNI)
}

func defaultWarpH3ProbeSNI(ctx context.Context, endpoint, sni string) error {
	if sni == "" {
		sni = warpMASQUESNI
	}
	tlsConf := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // Reachability probe only; live tunnel validates account identity
		NextProtos:         []string{"h3"},
	}
	conn, err := quic.DialAddr(ctx, endpoint, tlsConf, &quic.Config{
		HandshakeIdleTimeout: warpH3ProbeTimeout,
		EnableDatagrams:      true,
	})
	if err != nil {
		return err
	}
	_ = conn.CloseWithError(0, "probe")
	return nil
}

func defaultWarpH2Probe(ctx context.Context, endpoint string) error {
	return defaultWarpH2ProbeSNI(ctx, endpoint, warpMASQUESNI)
}

func defaultWarpH2ProbeSNI(ctx context.Context, endpoint, sni string) error {
	return warpH2ProbeSNIViaDialer(ctx, endpoint, sni, nil)
}

func warpH2ProbeSNIViaDialer(ctx context.Context, endpoint, sni string, dialFn func(context.Context, string, string) (net.Conn, error)) error {
	if sni == "" {
		sni = warpMASQUESNI
	}
	var raw net.Conn
	var err error
	if dialFn != nil {
		raw, err = dialFn(ctx, "tcp", endpoint)
	} else {
		d := net.Dialer{Timeout: warpH2ProbeTimeout}
		raw, err = d.DialContext(ctx, "tcp", endpoint)
	}
	if err != nil {
		return err
	}
	defer raw.Close()
	uc := utls.UClient(raw, &utls.Config{
		ServerName:                         sni,
		InsecureSkipVerify:                 true,
		NextProtos:                         []string{"h2"},
		PreferSkipResumptionOnNilExtension: true,
	}, utls.HelloChrome_Auto)
	if err := uc.HandshakeContext(ctx); err != nil {
		return err
	}
	return nil
}

// ProbeWarpMASQUEViaDialer probes Cloudflare MASQUE HTTP/2 endpoints through a caller-provided non-WARP
// tunnel dialer (Tier 4 fallback when the local ISP blocks direct access to all Cloudflare WARP IP ranges).
func ProbeWarpMASQUEViaDialer(
	ctx context.Context,
	endpoints []string,
	sni string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) WarpProbeResult {
	if dialFn == nil {
		return WarpProbeResult{Mode: WarpPathSkip, Reason: "нет активного не-WARP туннеля для Tier 4"}
	}
	if len(endpoints) == 0 {
		endpoints = DefaultWarpEndpoints
	}
	if sni == "" {
		sni = warpMASQUESNI
	}
	batch := endpoints
	if len(batch) > 4 {
		batch = batch[:4]
	}
	rCtx, rCancel := context.WithTimeout(ctx, 4000*time.Millisecond)
	defer rCancel()

	type outcome struct {
		ep    string
		rttMs int
		err   error
	}
	ch := make(chan outcome, len(batch))
	for _, ep := range batch {
		go func(target string) {
			t0 := time.Now()
			err := warpH2ProbeSNIViaDialer(rCtx, target, sni, dialFn)
			ms := int(time.Since(t0).Milliseconds())
			if ms <= 0 {
				ms = 1
			}
			ch <- outcome{ep: target, rttMs: ms, err: err}
		}(ep)
	}
	var win *outcome
	var firstErr error
	for i := 0; i < len(batch); i++ {
		res := <-ch
		if res.err == nil && win == nil {
			wc := res
			win = &wc
			rCancel()
		} else if res.err != nil && firstErr == nil {
			firstErr = res.err
		}
	}
	if win != nil {
		// Do NOT reset direct Cloudflare cooldown: Tier 4 succeeded *through* the VPN pool, not directly!
		return WarpProbeResult{
			Mode:     WarpPathH2,
			Endpoint: win.ep,
			SNI:      sni,
			RTTMs:    win.rttMs,
			ViaPool:  true,
			Reason:   fmt.Sprintf("MASQUE HTTP/2 через VPN-пул доступен (%s, %d мс)", win.ep, win.rttMs),
		}
	}
	reason := "MASQUE HTTP/2 через пул недоступен"
	if firstErr != nil {
		reason = fmt.Sprintf("MASQUE HTTP/2 через пул недоступен: %v", firstErr)
	}
	return WarpProbeResult{
		Mode:     WarpPathSkip,
		Endpoint: batch[0],
		ViaPool:  true,
		Reason:   reason,
	}
}

// WarpSlot implements TransportSlot, RawL3Transport (H3 & H2 MASQUE CONNECT-IP), and PowerIdleController
// as a secondary Cloudflare FAST lane slot. Never admitted into StrictClean or Multi-Hop exits.
type WarpSlot struct {
	id         uint64
	endpoint   string
	sni        string
	connectURI string
	mode       WarpPathMode
	viaPool    bool
	dialFn     func(context.Context, string, string) (net.Conn, error)
	account    *WarpAccount
	l3         *L3Stack
	quicConn   quic.Connection
	reqStream  http3.RequestStream
	h2Raw      net.Conn
	h2Framer   *http2.Framer
	h2WriteMu  sync.Mutex
	mtu        int

	txBytes   atomic.Uint64
	rxBytes   atomic.Uint64
	powerIdle atomic.Bool
	alive     atomic.Bool
	doneCh    chan struct{}
	wakeCh    chan struct{}
	closeOnce sync.Once

	natMu    sync.RWMutex
	natDemux func([]byte) bool
}

// ConnectWarpSlot dials a WARP/MASQUE FAST slot directly using probed mode (H3 or H2 CONNECT-IP over RFC 9484).
func ConnectWarpSlot(ctx context.Context, acc *WarpAccount, probe WarpProbeResult, dnsServers []netip.Addr) (*WarpSlot, error) {
	return ConnectWarpSlotWithDialer(ctx, acc, probe, dnsServers, nil)
}

// ConnectWarpSlotWithDialer dials a WARP/MASQUE FAST slot either directly (dialFn==nil) or via an
// active non-WARP pool slot (dialFn!=nil, forced to MASQUE HTTP/2 over TCP).
func ConnectWarpSlotWithDialer(
	ctx context.Context,
	acc *WarpAccount,
	probe WarpProbeResult,
	dnsServers []netip.Addr,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*WarpSlot, error) {
	if probe.Mode == WarpPathSkip {
		return nil, errors.New("warp path blocked/skipped")
	}
	ep := probe.Endpoint
	if ep == "" {
		ep = DefaultWarpEndpoints[0]
	}
	sni := probe.SNI
	if sni == "" {
		sni = warpMASQUESNI
	}
	localIP := netip.MustParseAddr("172.16.0.2")
	if acc != nil && acc.IPv4 != "" {
		if parsed, err := netip.ParseAddr(strings.SplitN(acc.IPv4, "/", 2)[0]); err == nil && parsed.Is4() {
			localIP = parsed
		}
	}

	l3, err := NewL3Stack(localIP, dnsServers, warpDefaultMTU)
	if err != nil {
		return nil, err
	}

	mode := probe.Mode
	if dialFn != nil || probe.ViaPool {
		mode = WarpPathH2
	}
	ws := &WarpSlot{
		id:         NextSlotID(),
		endpoint:   ep,
		sni:        sni,
		connectURI: warpMASQUEConnectURI,
		mode:       mode,
		viaPool:    probe.ViaPool || dialFn != nil,
		dialFn:     dialFn,
		account:    acc,
		l3:         l3,
		mtu:        warpDefaultMTU,
		doneCh:     make(chan struct{}),
		wakeCh:     make(chan struct{}, 1),
	}
	ws.alive.Store(true)

	if mode == WarpPathH3 {
		if err := ws.dialMASQUEH3(ctx); err != nil {
			l3.Close()
			return nil, err
		}
		go ws.h3PumpLoop()
		go ws.idleAwareKeepaliveLoop()
		return ws, nil
	}

	if err := ws.dialMASQUEH2(ctx); err != nil {
		l3.Close()
		return nil, err
	}
	go ws.h2PumpLoop()
	go ws.idleAwareKeepaliveLoop()
	return ws, nil
}

func (w *WarpSlot) buildAccountCertChain() ([]tls.Certificate, []utls.Certificate, *ecdsa.PublicKey) {
	var stdCerts []tls.Certificate
	var uCerts []utls.Certificate
	var peerPub *ecdsa.PublicKey
	if w.account == nil {
		return nil, nil, nil
	}
	if w.account.PeerPublicKeyB64 != "" {
		if spki, err := decodeFlexibleBase64(w.account.PeerPublicKeyB64); err == nil {
			if k, err := x509.ParsePKIXPublicKey(spki); err == nil {
				if ecPub, ok := k.(*ecdsa.PublicKey); ok {
					peerPub = ecPub
				}
			}
		}
	}
	if w.account.PrivateKeyB64 != "" {
		if der, err := decodeFlexibleBase64(w.account.PrivateKeyB64); err == nil {
			if keyAny, err := x509.ParsePKCS8PrivateKey(der); err == nil {
				if ec, ok := keyAny.(*ecdsa.PrivateKey); ok {
					if certDER, cerr := createWarpClientCert(ec); cerr == nil {
						stdCerts = []tls.Certificate{{
							Certificate: [][]byte{certDER},
							PrivateKey:  ec,
						}}
						uCerts = []utls.Certificate{{
							Certificate: [][]byte{certDER},
							PrivateKey:  ec,
						}}
					}
				}
			}
		}
	}
	return stdCerts, uCerts, peerPub
}

func verifyWarpPeerPubKey(rawCerts [][]byte, peerPub *ecdsa.PublicKey) error {
	if peerPub == nil {
		return nil
	}
	for _, raw := range rawCerts {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			continue
		}
		if ec, ok := c.PublicKey.(*ecdsa.PublicKey); ok && ec.Equal(peerPub) {
			return nil
		}
	}
	return errors.New("warp masque peer public key mismatch")
}

// encodeRouteAdvertisementCapsule encodes an RFC 9484 ROUTE_ADVERTISEMENT (type 0x03) capsule
// covering 0.0.0.0-255.255.255.255 (IPv4) + ::-ffff... (IPv6).
func encodeRouteAdvertisementCapsule() []byte {
	var payload [44]byte
	// Range 1: IPv4 all
	payload[0] = 4
	payload[1], payload[2], payload[3], payload[4] = 0, 0, 0, 0
	payload[5], payload[6], payload[7], payload[8] = 255, 255, 255, 255
	payload[9] = 0 // all IP protocols
	// Range 2: IPv6 all
	payload[10] = 6
	for i := 0; i < 16; i++ {
		payload[11+i] = 0
		payload[27+i] = 255
	}
	payload[43] = 0

	capFrame := make([]byte, 0, 2+len(payload))
	capFrame = quicvarint.Append(capFrame, 0x03) // ROUTE_ADVERTISEMENT
	capFrame = quicvarint.Append(capFrame, uint64(len(payload)))
	capFrame = append(capFrame, payload[:]...)
	return capFrame
}

func encodeDatagramCapsule(pkt []byte) []byte {
	payloadLen := uint64(1 + len(pkt))
	out := make([]byte, 0, 1+binary.MaxVarintLen64+int(payloadLen))
	out = quicvarint.Append(out, 0x00) // DATAGRAM capsule
	out = quicvarint.Append(out, payloadLen)
	out = append(out, 0x00) // RFC 9484 Context ID 0
	out = append(out, pkt...)
	return out
}

func (w *WarpSlot) dialMASQUEH3(ctx context.Context) error {
	stdCerts, _, peerPub := w.buildAccountCertChain()
	tlsConf := &tls.Config{
		ServerName:         w.sni,
		NextProtos:         []string{"h3"},
		Certificates:       stdCerts,
		InsecureSkipVerify: true,
	}
	if peerPub != nil {
		tlsConf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyWarpPeerPubKey(rawCerts, peerPub)
		}
	}
	qCfg := &quic.Config{
		HandshakeIdleTimeout: 5 * time.Second,
		MaxIdleTimeout:       90 * time.Second,
		KeepAlivePeriod:      0, // Driven by idleAwareKeepaliveLoop
		EnableDatagrams:      true,
	}
	qConn, err := quic.DialAddr(ctx, w.endpoint, tlsConf, qCfg)
	if err != nil {
		return fmt.Errorf("warp h3 dial: %w", err)
	}
	h3Tr := &http3.Transport{
		EnableDatagrams: true,
		QUICConfig:      qCfg,
	}
	cc := h3Tr.NewClientConn(qConn)
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		_ = qConn.CloseWithError(0, "open stream failed")
		return err
	}
	connectURI := w.connectURI
	if connectURI == "" {
		connectURI = warpMASQUEConnectURI
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, connectURI, nil)
	if err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "req err")
		return err
	}
	req.Proto = warpMASQUEProto
	req.Header.Set("Capsule-Protocol", "?1")
	req.Header.Set("User-Agent", "")
	if err := str.SendRequestHeader(req); err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "send header failed")
		return err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "read resp failed")
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "connect-ip rejected")
		return fmt.Errorf("masque h3 connect-ip status %d", resp.StatusCode)
	}
	if _, err := str.Write(encodeRouteAdvertisementCapsule()); err != nil {
		_ = str.Close()
		_ = qConn.CloseWithError(0, "route adv failed")
		return fmt.Errorf("masque h3 route adv: %w", err)
	}
	w.quicConn = qConn
	w.reqStream = str
	return nil
}

// dialMASQUEH2 establishes an authentic RFC 9484 CONNECT-IP tunnel over HTTP/2 using http2.Framer + HPACK
// (standard http2.ClientConn cannot emit Extended CONNECT with :protocol=cf-connect-ip).
func (w *WarpSlot) dialMASQUEH2(ctx context.Context) error {
	var raw net.Conn
	var err error
	if w.dialFn != nil {
		raw, err = w.dialFn(ctx, "tcp", w.endpoint)
	} else {
		d := net.Dialer{Timeout: 5 * time.Second}
		raw, err = d.DialContext(ctx, "tcp", w.endpoint)
	}
	if err != nil {
		return err
	}
	_, uCerts, peerPub := w.buildAccountCertChain()
	uCfg := &utls.Config{
		ServerName:                         w.sni,
		NextProtos:                         []string{"h2"},
		Certificates:                       uCerts,
		InsecureSkipVerify:                 true,
		PreferSkipResumptionOnNilExtension: true,
	}
	if peerPub != nil {
		uCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verifyWarpPeerPubKey(rawCerts, peerPub)
		}
	}
	uc := utls.UClient(raw, uCfg, utls.HelloChrome_Auto)
	if err := uc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return err
	}

	if dl, hasDL := ctx.Deadline(); hasDL {
		_ = uc.SetDeadline(dl)
		defer uc.SetDeadline(time.Time{})
	}
	if _, err := io.WriteString(uc, http2.ClientPreface); err != nil {
		_ = uc.Close()
		return err
	}

	framer := http2.NewFramer(uc, uc)
	framer.SetMaxReadFrameSize(1 << 20)
	hpackDec := hpack.NewDecoder(4096, nil)
	framer.ReadMetaHeaders = hpackDec

	if err := framer.WriteSettings(
		http2.Setting{ID: http2.SettingID(h2SettingEnableConnectProtocol), Val: 1},
		http2.Setting{ID: http2.SettingID(h2SettingInitialWindowSize), Val: 1 << 20},
	); err != nil {
		_ = uc.Close()
		return err
	}
	if err := framer.WriteWindowUpdate(0, 1<<20); err != nil {
		_ = uc.Close()
		return err
	}

	// Per RFC 8441 §3, wait for server's initial SETTINGS frame before emitting Extended CONNECT (:protocol)
	// so strict HTTP/2 peers never reject stream 1 with PROTOCOL_ERROR.
	for i := 0; i < 4; i++ {
		fr, ferr := framer.ReadFrame()
		if ferr != nil {
			_ = uc.Close()
			return fmt.Errorf("masque h2 server settings read: %w", ferr)
		}
		switch f := fr.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = framer.WriteSettingsAck()
				i = 4
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = framer.WritePing(true, f.Data)
			}
		case *http2.GoAwayFrame:
			_ = uc.Close()
			return fmt.Errorf("masque h2 goaway before connect: %v", f.ErrCode)
		}
	}

	var hdrBuf bytes.Buffer
	enc := hpack.NewEncoder(&hdrBuf)
	authority := strings.TrimPrefix(strings.TrimPrefix(w.connectURI, "https://"), "http://")
	if authority == "" {
		authority = "cloudflareaccess.com"
	}
	for _, hf := range []hpack.HeaderField{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":protocol", Value: warpMASQUEProto},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: "/"},
		{Name: "capsule-protocol", Value: "?1"},
		{Name: "user-agent", Value: ""},
	} {
		_ = enc.WriteField(hf)
	}
	if err := framer.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hdrBuf.Bytes(),
		EndHeaders:    true,
		EndStream:     false,
	}); err != nil {
		_ = uc.Close()
		return err
	}

	// Read frames until Stream 1 Extended CONNECT :status is verified.
	gotStatus := ""
	for gotStatus == "" {
		fr, ferr := framer.ReadFrame()
		if ferr != nil {
			_ = uc.Close()
			return fmt.Errorf("masque h2 handshake read: %w", ferr)
		}
		switch f := fr.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = framer.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = framer.WritePing(true, f.Data)
			}
		case *http2.MetaHeadersFrame:
			if f.StreamID == 1 {
				for _, field := range f.Fields {
					if field.Name == ":status" {
						gotStatus = field.Value
					}
				}
			}
		case *http2.RSTStreamFrame:
			_ = uc.Close()
			return fmt.Errorf("masque h2 rst stream error %v", f.ErrCode)
		case *http2.GoAwayFrame:
			_ = uc.Close()
			return fmt.Errorf("masque h2 goaway error %v", f.ErrCode)
		}
	}
	if !strings.HasPrefix(gotStatus, "2") {
		_ = uc.Close()
		return fmt.Errorf("masque h2 connect-ip status %s", gotStatus)
	}

	if err := framer.WriteData(1, false, encodeRouteAdvertisementCapsule()); err != nil {
		_ = uc.Close()
		return fmt.Errorf("masque h2 route adv: %w", err)
	}

	w.h2Raw = uc
	w.h2Framer = framer
	return nil
}

func (w *WarpSlot) writeH2Data(payload []byte) error {
	if w.h2Framer == nil {
		return errors.New("h2 framer unavailable")
	}
	w.h2WriteMu.Lock()
	defer w.h2WriteMu.Unlock()
	const maxH2Frame = 16384
	for len(payload) > 0 {
		chunk := payload
		if len(chunk) > maxH2Frame {
			chunk = payload[:maxH2Frame]
		}
		if err := w.h2Framer.WriteData(1, false, chunk); err != nil {
			return err
		}
		w.txBytes.Add(uint64(len(chunk)))
		payload = payload[len(chunk):]
	}
	return nil
}

func (w *WarpSlot) h2PumpLoop() {
	defer func() { _ = w.Close() }()
	pumpCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Outbound L3Stack IP packets -> HTTP/2 Stream 1 RFC 9297 DATAGRAM capsules.
	go func() {
		defer cancel()
		for w.alive.Load() {
			pkt, ok := w.l3.ReadOutbound(pumpCtx)
			if !ok {
				return
			}
			view := pkt.ToView()
			raw := view.AsSlice()
			capBytes := encodeDatagramCapsule(raw)
			pkt.DecRef()
			if err := w.writeH2Data(capBytes); err != nil {
				return
			}
		}
	}()

	var capBuf []byte
	var unackedFlow uint32
	for w.alive.Load() {
		fr, err := w.h2Framer.ReadFrame()
		if err != nil {
			return
		}
		switch f := fr.(type) {
		case *http2.DataFrame:
			data := f.Data()
			if len(data) > 0 {
				w.rxBytes.Add(uint64(len(data)))
				capBuf = append(capBuf, data...)
				unackedFlow += uint32(len(data))
				if unackedFlow >= 256*1024 {
					w.h2WriteMu.Lock()
					_ = w.h2Framer.WriteWindowUpdate(0, unackedFlow)
					_ = w.h2Framer.WriteWindowUpdate(1, unackedFlow)
					w.h2WriteMu.Unlock()
					unackedFlow = 0
				}
				capBuf = w.drainCapsules(capBuf)
			}
			if f.StreamEnded() {
				return
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				w.h2WriteMu.Lock()
				_ = w.h2Framer.WritePing(true, f.Data)
				w.h2WriteMu.Unlock()
			}
		case *http2.SettingsFrame:
			if !f.IsAck() {
				w.h2WriteMu.Lock()
				_ = w.h2Framer.WriteSettingsAck()
				w.h2WriteMu.Unlock()
			}
		case *http2.RSTStreamFrame:
			if f.StreamID == 1 {
				return
			}
		case *http2.GoAwayFrame:
			return
		}
	}
}

func (w *WarpSlot) drainCapsules(buf []byte) []byte {
	orig := buf
	for len(buf) > 0 {
		capType, n1, err := quicvarint.Parse(buf)
		if err != nil {
			// Need more bytes unless buffer is corruptly oversized.
			if len(buf) > 64*1024 {
				return orig[:0]
			}
			break
		}
		capLen, n2, err := quicvarint.Parse(buf[n1:])
		if err != nil {
			if len(buf) > 64*1024 {
				return orig[:0]
			}
			break
		}
		hdrLen := n1 + n2
		if capLen > 64*1024 {
			return orig[:0]
		}
		total := hdrLen + int(capLen)
		if len(buf) < total {
			break
		}
		payload := buf[hdrLen:total]
		if capType == 0x00 && len(payload) > 1 {
			if ctxID, nCtx, cerr := quicvarint.Parse(payload); cerr == nil && ctxID == 0 && nCtx < len(payload) {
				ipPkt := payload[nCtx:]
				w.natMu.RLock()
				demux := w.natDemux
				w.natMu.RUnlock()
				if demux == nil || !demux(ipPkt) {
					w.l3.InjectInbound(ipPkt)
				}
			}
		}
		buf = buf[total:]
	}
	if len(buf) == 0 {
		return orig[:0]
	}
	n := copy(orig, buf)
	return orig[:n]
}

func (w *WarpSlot) h3PumpLoop() {
	defer func() { _ = w.Close() }()
	pumpCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Outbound L3 stack packets -> RFC 9484 Quarter Stream Context ID 0 + IP payload datagram.
	go func() {
		defer cancel()
		var hdrBuf [2]byte
		qLen := len(quicvarint.Append(hdrBuf[:0], 0))
		for w.alive.Load() {
			pkt, ok := w.l3.ReadOutbound(pumpCtx)
			if !ok {
				return
			}
			view := pkt.ToView()
			raw := view.AsSlice()
			dgram := make([]byte, qLen+len(raw))
			copy(dgram[:qLen], hdrBuf[:qLen])
			copy(dgram[qLen:], raw)
			pkt.DecRef()
			if err := w.reqStream.SendDatagram(dgram); err != nil {
				return
			}
			w.txBytes.Add(uint64(len(dgram)))
		}
	}()

	// Inbound H3 Datagrams -> strip Context ID 0 -> L3 NAT demux or gVisor L3 stack.
	for w.alive.Load() {
		dgram, err := w.reqStream.ReceiveDatagram(pumpCtx)
		if err != nil {
			return
		}
		w.rxBytes.Add(uint64(len(dgram)))
		ctxID, n, err := quicvarint.Parse(dgram)
		if err != nil || ctxID != 0 || n >= len(dgram) {
			continue
		}
		payload := dgram[n:]
		w.natMu.RLock()
		demux := w.natDemux
		w.natMu.RUnlock()
		if demux != nil && demux(payload) {
			continue
		}
		w.l3.InjectInbound(payload)
	}
}

func createWarpClientCert(key *ecdsa.PrivateKey) ([]byte, error) {
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	return x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
}

func (w *WarpSlot) ID() uint64            { return w.id }
func (w *WarpSlot) Endpoint() string      { return w.endpoint }
func (w *WarpSlot) MTU() int              { return w.mtu }
func (w *WarpSlot) ProtocolBadge() string { return w.mode.String() }
func (w *WarpSlot) TransportKind() string { return "warp_masque" }
func (w *WarpSlot) Stats() (uint64, uint64) {
	return w.txBytes.Load(), w.rxBytes.Load()
}
func (w *WarpSlot) Alive() bool         { return w.alive.Load() }
func (w *WarpSlot) Done() <-chan struct{} { return w.doneCh }
func (w *WarpSlot) SetPowerIdle(idle bool) {
	prev := w.powerIdle.Swap(idle)
	if prev && !idle && w.wakeCh != nil {
		select {
		case w.wakeCh <- struct{}{}:
		default:
		}
	}
}

// idleAwareKeepaliveLoop sends lightweight keepalive pings every 25s ONLY while active (!powerIdle)
// and sleeps with ZERO radio wakeups when the phone screen is OFF (powerIdle=true).
func (w *WarpSlot) idleAwareKeepaliveLoop() {
	tm := time.NewTimer(25 * time.Second)
	defer tm.Stop()
	for {
		if w.powerIdle.Load() {
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			select {
			case <-w.doneCh:
				return
			case <-w.wakeCh:
				tm.Reset(25 * time.Second)
				continue
			}
		}
		select {
		case <-w.doneCh:
			return
		case <-w.wakeCh:
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			tm.Reset(25 * time.Second)
		case <-tm.C:
			if !w.powerIdle.Load() && w.alive.Load() {
				if w.h2Framer != nil {
					var pData [8]byte
					binary.LittleEndian.PutUint64(pData[:], uint64(time.Now().UnixNano()))
					w.h2WriteMu.Lock()
					err := w.h2Framer.WritePing(false, pData)
					w.h2WriteMu.Unlock()
					if err != nil {
						_ = w.Close()
						return
					}
				} else if w.quicConn != nil {
					if w.quicConn.Context().Err() != nil {
						_ = w.Close()
						return
					}
				}
			}
			tm.Reset(25 * time.Second)
		}
	}
}

func (w *WarpSlot) LocalIPv4() [4]byte {
	if w.l3 != nil {
		return w.l3.LocalIPv4()
	}
	return [4]byte{}
}

func (w *WarpSlot) SendRawIP(pkt []byte) bool {
	if !w.alive.Load() || len(pkt) == 0 {
		return false
	}
	if w.reqStream != nil {
		dgram := make([]byte, 1+len(pkt))
		dgram[0] = 0x00 // Context ID 0 (IP payload)
		copy(dgram[1:], pkt)
		if err := w.reqStream.SendDatagram(dgram); err != nil {
			return false
		}
		w.txBytes.Add(uint64(len(dgram)))
		return true
	}
	if w.h2Framer != nil {
		return w.writeH2Data(encodeDatagramCapsule(pkt)) == nil
	}
	return false
}

func (w *WarpSlot) SetNATDemux(fn func([]byte) bool) {
	w.natMu.Lock()
	w.natDemux = fn
	w.natMu.Unlock()
}

func (w *WarpSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !w.alive.Load() || w.l3 == nil {
		return nil, net.ErrClosed
	}
	return w.l3.DialContext(ctx, network, address)
}

func (w *WarpSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	if w.l3 == nil {
		return nil, net.ErrClosed
	}
	return w.l3.LookupHost(ctx, host)
}

func (w *WarpSlot) LookupIPv4Cached(host string) ([4]byte, bool) {
	if w.l3 == nil {
		return [4]byte{}, false
	}
	return w.l3.LookupIPv4Cached(host)
}

func (w *WarpSlot) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
	if !w.alive.Load() || w.l3 == nil {
		return 0, net.ErrClosed
	}
	t0 := time.Now()
	c, err := w.l3.DialContext(ctx, "tcp", "1.1.1.1:443")
	if err != nil {
		return 0, err
	}
	_ = c.Close()
	ms := int(time.Since(t0).Milliseconds())
	if ms <= 0 {
		ms = 1
	}
	return ms, nil
}

func (w *WarpSlot) Close() error {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.doneCh)
		if w.reqStream != nil {
			_ = w.reqStream.Close()
		}
		if w.quicConn != nil {
			_ = w.quicConn.CloseWithError(0, "closed")
		}
		if w.h2Raw != nil {
			_ = w.h2Raw.Close()
		}
		if w.l3 != nil {
			w.l3.Close()
		}
	})
	return nil
}

type stubAddr string

func (a stubAddr) Network() string { return "tcp" }
func (a stubAddr) String() string  { return string(a) }
