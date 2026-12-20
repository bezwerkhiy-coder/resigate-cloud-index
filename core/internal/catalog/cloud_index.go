package catalog

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"resigate/core/internal/netbridge"
	"strings"
	"sync"
	"time"
)

const (
	// IndexVersion1 identifies the compact gzipped + Ed25519-signed node catalog format.
	IndexVersion1 = 1
	// PKIRefVPNGateDefault lets 100+ VPNGate nodes omit the duplicated 3.8 KB CA/cert/key footer.
	PKIRefVPNGateDefault = "vpngate_default"

	// DefaultIndexPublicKeyHex is the compiled-in verifying key for official/CI index snapshots.
	DefaultIndexPublicKeyHex = "3fd88f7b7446acf12d1ec8b37109a68159a82a23195dc9f2d2b3a7963fa9ab4f"

	// CloudIndexSoftStaleGrace allows a cryptographically verified Ed25519 snapshot up to 12h past
	// ExpiresAtUnix as a fallback when no fresher mirror responds (avoids seeding 3-day-dead relays).
	CloudIndexSoftStaleGrace = 12 * time.Hour
)

// DefaultIndexURLs lists the signed cloud index mirrors updated via GitHub Actions.
// raw.githubusercontent.com is tried first because jsDelivr aggressively caches mutable branch tags.
var DefaultIndexURLs = []string{
	"https://raw.githubusercontent.com/bezwerkhiy-coder/resigate-cloud-index/index-data/index_v1.json.gz",
	"https://cdn.jsdelivr.net/gh/bezwerkhiy-coder/resigate-cloud-index@index-data/index_v1.json.gz",
}

// DefaultRUBypassPackages lists verified Russian banking, payment, telecom, state, and media Android packages.
var DefaultRUBypassPackages = []string{
	// Banks & Payments
	"ru.sberbankmobile", "ru.sberbank_sbbol", "ru.sberbank.investor",
	"com.idamob.tinkoff.android", "ru.tbank.myt", "ru.tinkoff.investing", "ru.tinkoff.sme", "ru.tinkoff.bnpl",
	"ru.vtb24.mobilebanking.android", "ru.vtb.corporate.android.main_application",
	"ru.alfabank.mobile.android",
	"ru.gazprombank.android.mobilebank.app", "ru.gazprombank.android",
	"ru.psbank.mobile", "psb.market.app", "ru.rshb.dbo",
	"ru.sovcomcard.halva.v1", "ru.sovcombank.halva",
	"ru.mts.bank", "ru.letobank.Prometheus", "ru.openbank", "logo.com.mbanking",
	"ru.raiffeisennews", "ru.raiffeisen.dbo", "ru.mkb.mobile", "ru.rosbank.android",
	"ru.uralsib.mobile", "ru.otpbank.mobile", "ru.rnkb.mobile", "ru.bspb", "ru.akbars.mobile",
	"ru.homecredit.mycredit", "ru.rencredit.app.mobile", "ru.tochka.bank", "ru.domclick.app",
	"ru.yoo.money", "ru.nspk.mirpay", "ru.nspk.sbpay", "ru.nspk.mir.loyalty",
	// Gosuslugi, Post, Transport & Telecom
	"ru.rostel", "ru.gosuslugi.auto", "ru.gosuslugi.goskey",
	"ru.russianpost.client.android", "com.cdek.client", "ru.rzd.pass", "ru.aeroflot.mobile",
	"ru.megafon.mlk", "ru.mts.mymts", "ru.mts.music.android", "ru.beeline.services", "ru.tele2.mytele2", "ru.yota.android",
	// Marketplaces, Ecosystems, Delivery, Maps & RU Media (NEVER include browsers!)
	"ru.ozon.app.android", "com.wildberries.ru", "com.avito.android",
	"ru.yandex.searchplugin", "ru.yandex.mail", "ru.yandex.yandexmaps", "ru.yandex.yandexnavi",
	"ru.yandex.taxi", "ru.yandex.market", "ru.yandex.music", "ru.yandex.eda", "ru.yandex.lavka", "ru.yandex.disk",
	"com.yandex.eda", "com.yandex.mobile.drive", "com.yandex.bank", "com.yandex.pay",
	"com.vkontakte.android", "ru.vk.store", "com.vk.im", "ru.mail.mailapp", "ru.ok.android", "ru.oneme.app",
	"ru.dublgis.dgismobile", "ru.starlinex.app",
	"ru.kinopoisk", "ru.kinopoisk.tv", "ru.ivi.client", "ru.okko.android",
	"ru.wink.android", "ru.premier.one", "ru.start.android", "ru.mts.kion", "ru.rutube.app", "ru.vgtrk.smotrim",
}

// DefaultRUBypassPrefixes catches newly re-issued banking/state/ecosystem APK clones across package renames.
var DefaultRUBypassPrefixes = []string{
	"ru.sberbank", "com.sberbank", "ru.sber.", "ru.tbank", "com.tbank", "ru.tinkoff",
	"ru.vtb", "ru.alfabank", "ru.gazprombank", "ru.psbank", "ru.rshb", "ru.sovcom",
	"ru.raiffeisen", "ru.rosbank", "ru.mkb", "ru.uralsib", "ru.otpbank", "ru.rnkb",
	"ru.bspb", "ru.akbars", "ru.ubrr", "ru.unicredit", "ru.homecredit", "ru.rencredit",
	"ru.letobank", "ru.pochtabank", "ru.tochka", "ru.domclick", "ru.yoo.",
	"ru.ozon.", "com.ozon.", "com.wildberries.", "ru.wb.", "com.avito.",
	"com.yandex.bank", "com.yandex.pay", "ru.rostel", "ru.gosuslugi", "ru.nalog", "ru.mos.",
	"ru.nspk", "ru.russianpost", "ru.cdek", "ru.rzd.", "ru.aeroflot", "ru.mts.", "ru.megafon.",
	"ru.beeline.", "ru.tele2.", "ru.t2.", "ru.yota.", "ru.rostelecom", "ru.dublgis.", "ru.2gis.",
	"ru.magnit.", "ru.x5.", "ru.pyaterochka.", "ru.perekrestok.", "ru.samokat.", "ru.vkusvill.",
	"ru.lenta.", "ru.instamart.", "ru.kuper.", "ru.dns_shop.", "ru.mvideo.", "ru.citilink.",
	"ru.dodopizza.", "ru.auto.", "ru.hh.", "ru.cian.", "ru.drom.", "ru.vk.", "com.vk.",
	"ru.rutube.", "ru.wink.", "ru.kinopoisk", "ru.ivi.", "ru.okko.",
}

// DefaultRUStrictBankPrefixes identifies apps known to inspect global ConnectivityManager/tun0 state.
var DefaultRUStrictBankPrefixes = []string{
	"ru.sberbank", "com.sberbank", "ru.tbank", "com.tbank", "ru.tinkoff", "com.idamob.tinkoff",
	"ru.vtb", "ru.alfabank", "ru.gazprombank", "ru.psbank", "ru.rshb", "ru.sovcom", "ru.raiffeisen",
	"ru.rosbank", "ru.mkb", "ru.uralsib", "ru.otpbank", "ru.rnkb", "ru.bspb", "ru.akbars",
	"ru.homecredit", "ru.rencredit", "ru.letobank", "ru.pochtabank", "ru.openbank", "ru.mts.bank",
	"ru.ozon.fintech", "com.yandex.bank", "ru.tochka", "ru.domclick", "logo.com.mbanking",
	"ru.rostel", "ru.gosuslugi", "ru.nalog", "ru.mos.", "ru.nspk",
}

// IndexNode stores one compact pre-validated relay entry in SignedIndexV1.
type IndexNode struct {
	ID            string `json:"id"`
	IP            string `json:"ip"`
	Port          int    `json:"port"`
	Proto         string `json:"proto,omitempty"` // tcp | udp | se | vless | hy2 | webtunnel
	CC            string `json:"cc"`
	Country       string `json:"country,omitempty"`
	City          string `json:"city,omitempty"`
	ISP           string `json:"isp,omitempty"`
	Tier          string `json:"tier,omitempty"` // GOLD | SILVER | BRONZE | FAST
	CleanOracles  int    `json:"cleanOracles,omitempty"`
	PingMs        int    `json:"pingMs,omitempty"`
	SpeedKbps     int    `json:"speedKbps,omitempty"`
	AdFreeYT      bool   `json:"adFreeYt,omitempty"`
	PKIRef        string `json:"pkiRef,omitempty"`     // "vpngate_default" omits 3.8 KB PKI blob
	OVPNBase64    string `json:"ovpnBase64,omitempty"` // non-empty only for custom/VPNBook OVPN
	TransportKind string `json:"transportKind,omitempty"`
	URI           string `json:"uri,omitempty"` // optional community L4 URI (vless:// / hy2:// / webtunnel://)
}

// IndexCatalogSummary publishes aggregate raw/supported catalog volumes observed during CI generation.
type IndexCatalogSummary struct {
	RawVLESS      int `json:"rawVless,omitempty"`
	RawHysteria2  int `json:"rawHysteria2,omitempty"`
	RawTrojan     int `json:"rawTrojan,omitempty"`
	RawStandard   int `json:"rawStandard,omitempty"`
	WarpEndpoints int `json:"warpEndpoints,omitempty"`
}

// SignedIndexV1 is the compact Ed25519-signed index distributed via CLI, GitHub Actions, or Cloudflare KV/Workers.
type SignedIndexV1 struct {
	Version          int                  `json:"version"`
	GeneratedAtUnix  int64                `json:"generatedAtUnix"`
	ExpiresAtUnix    int64                `json:"expiresAtUnix"`
	Nodes            []IndexNode          `json:"nodes"`
	RUBypassPackages []string             `json:"ruBypassPackages,omitempty"`
	RUBypassPrefixes []string             `json:"ruBypassPrefixes,omitempty"`
	WarpEndpoints    []string             `json:"warpEndpoints,omitempty"`
	CatalogSummary   *IndexCatalogSummary `json:"catalogSummary,omitempty"`
	SignatureBase64  string               `json:"signature"`
}

// RUBypassConfig merges built-in Russian banking/state package lists with signed index updates.
type RUBypassConfig struct {
	Packages           []string `json:"packages"`
	Prefixes           []string `json:"prefixes"`
	StrictBankPrefixes []string `json:"strictBankPrefixes"`
	IndexUpdatedAtUnix int64    `json:"indexUpdatedAtUnix,omitempty"`
}

var (
	ruBypassMu        sync.RWMutex
	activeRUPackages  = append([]string(nil), DefaultRUBypassPackages...)
	activeRUPrefixes  = append([]string(nil), DefaultRUBypassPrefixes...)
	activeRUUpdatedAt int64
)

// UpdateRUBypassFromIndex merges validated dynamic banking/state package rules from a verified index.
func UpdateRUBypassFromIndex(idx *SignedIndexV1) {
	if idx == nil {
		return
	}
	pkgSet := make(map[string]struct{}, len(DefaultRUBypassPackages)+len(idx.RUBypassPackages))
	pkgs := make([]string, 0, len(DefaultRUBypassPackages)+len(idx.RUBypassPackages))
	for _, p := range DefaultRUBypassPackages {
		p = strings.TrimSpace(p)
		if p != "" {
			if _, ok := pkgSet[p]; !ok {
				pkgSet[p] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}
	for _, p := range idx.RUBypassPackages {
		p = strings.TrimSpace(p)
		if p != "" {
			if _, ok := pkgSet[p]; !ok {
				pkgSet[p] = struct{}{}
				pkgs = append(pkgs, p)
			}
		}
	}

	pfxSet := make(map[string]struct{}, len(DefaultRUBypassPrefixes)+len(idx.RUBypassPrefixes))
	pfxs := make([]string, 0, len(DefaultRUBypassPrefixes)+len(idx.RUBypassPrefixes))
	for _, p := range DefaultRUBypassPrefixes {
		p = strings.TrimSpace(p)
		if p != "" {
			if _, ok := pfxSet[p]; !ok {
				pfxSet[p] = struct{}{}
				pfxs = append(pfxs, p)
			}
		}
	}
	for _, p := range idx.RUBypassPrefixes {
		p = strings.TrimSpace(p)
		if p != "" {
			if _, ok := pfxSet[p]; !ok {
				pfxSet[p] = struct{}{}
				pfxs = append(pfxs, p)
			}
		}
	}

	ruBypassMu.Lock()
	activeRUPackages = pkgs
	activeRUPrefixes = pfxs
	activeRUUpdatedAt = idx.GeneratedAtUnix
	ruBypassMu.Unlock()
}

// GetActiveRUBypassConfig returns the current merged RU app bypass package & prefix catalog.
func GetActiveRUBypassConfig() RUBypassConfig {
	ruBypassMu.RLock()
	defer ruBypassMu.RUnlock()
	return RUBypassConfig{
		Packages:           append([]string(nil), activeRUPackages...),
		Prefixes:           append([]string(nil), activeRUPrefixes...),
		StrictBankPrefixes: append([]string(nil), DefaultRUStrictBankPrefixes...),
		IndexUpdatedAtUnix: activeRUUpdatedAt,
	}
}

// DefaultVPNGatePKI returns the canonical CA/cert/key block shared across VPNGate configs.
func DefaultVPNGatePKI() string {
	return defaultVPNGatePKI
}

// ReconstructOVPNFromPKIRef rebuilds full OpenVPN profile bytes from compact PKIRef metadata.
func ReconstructOVPNFromPKIRef(n IndexNode) ([]byte, error) {
	if strings.EqualFold(strings.TrimSpace(n.PKIRef), PKIRefVPNGateDefault) {
		if n.IP == "" || n.Port <= 0 || n.Port > 65535 {
			return nil, errors.New("cloud index: invalid endpoint for pkiRef reconstruction")
		}
		proto := n.Proto
		if strings.EqualFold(proto, "se") {
			proto = "tcp"
		}
		return synthesizeProfile(n.IP, n.Port, proto, defaultVPNGatePKI), nil
	}
	if strings.TrimSpace(n.OVPNBase64) == "" {
		return nil, errors.New("cloud index: missing ovpnBase64 and pkiRef")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(n.OVPNBase64))
	if err != nil {
		return nil, err
	}
	if extractPKITail(raw) == "" {
		raw = completeMinimalOVPN(raw, n.IP, n.Port, defaultVPNGatePKI)
	}
	return raw, nil
}

// ParseEd25519PublicKeyHex decodes a hex-encoded 32-byte Ed25519 verifying key.
func ParseEd25519PublicKeyHex(hexKey string) (ed25519.PublicKey, error) {
	clean := strings.TrimSpace(hexKey)
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key length")
	}
	return ed25519.PublicKey(raw), nil
}

func canonicalPayloadBytes(idx *SignedIndexV1) ([]byte, error) {
	if idx == nil {
		return nil, errors.New("nil index")
	}
	cp := *idx
	cp.SignatureBase64 = ""
	return json.Marshal(&cp)
}

// SignIndex computes the Ed25519 signature over canonical SignedIndexV1 fields and sets SignatureBase64.
func SignIndex(idx *SignedIndexV1, priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid Ed25519 private key length")
	}
	payload, err := canonicalPayloadBytes(idx)
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	idx.SignatureBase64 = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// MarshalSignedIndexGzip serializes and gzips SignedIndexV1 into compact wire bytes (~12-18 KB for 100 VPNGate nodes).
func MarshalSignedIndexGzip(idx *SignedIndexV1) ([]byte, error) {
	raw, err := json.Marshal(idx)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// VerifyAndDecodeIndex parses JSON or gzipped JSON bytes, verifies Ed25519 signature against pubKeys,
// and strictly enforces the ExpiresAtUnix lifetime check against nowUnix.
func VerifyAndDecodeIndex(raw []byte, pubKeys []ed25519.PublicKey, nowUnix int64) (*SignedIndexV1, error) {
	idx, _, err := VerifyAndDecodeIndexWithGrace(raw, pubKeys, nowUnix, 0)
	return idx, err
}

// VerifyAndDecodeIndexWithGrace parses JSON or gzipped JSON bytes, ALWAYS strictly verifies the Ed25519
// signature first, and optionally allows an expired snapshot up to maxStaleGrace past ExpiresAtUnix
// (returning stale=true when the grace window was used).
func VerifyAndDecodeIndexWithGrace(raw []byte, pubKeys []ed25519.PublicKey, nowUnix int64, maxStaleGrace time.Duration) (*SignedIndexV1, bool, error) {
	if len(raw) == 0 {
		return nil, false, errors.New("cloud index: empty payload")
	}
	data := raw
	if len(raw) >= 2 && raw[0] == 0x1F && raw[1] == 0x8B {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, err
		}
		var dec []byte
		dec, err = io.ReadAll(io.LimitReader(gr, 4<<20))
		_ = gr.Close()
		if err != nil {
			return nil, false, err
		}
		data = dec
	}
	var idx SignedIndexV1
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, false, err
	}
	if idx.Version != IndexVersion1 {
		return nil, false, errors.New("cloud index: unsupported version")
	}
	// Always verify Ed25519 authenticity BEFORE checking soft-stale grace!
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(idx.SignatureBase64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, false, errors.New("cloud index: malformed signature")
	}
	payload, err := canonicalPayloadBytes(&idx)
	if err != nil {
		return nil, false, err
	}
	validSig := false
	for _, pk := range pubKeys {
		if len(pk) == ed25519.PublicKeySize && ed25519.Verify(pk, payload, sig) {
			validSig = true
			break
		}
	}
	if !validSig {
		return nil, false, errors.New("cloud index: Ed25519 signature verification failed")
	}
	if idx.ExpiresAtUnix <= 0 {
		return nil, false, errors.New("cloud index: snapshot expired")
	}
	if nowUnix <= idx.ExpiresAtUnix {
		return &idx, false, nil
	}
	if maxStaleGrace > 0 && nowUnix <= idx.ExpiresAtUnix+int64(maxStaleGrace.Seconds()) {
		return &idx, true, nil
	}
	return nil, false, errors.New("cloud index: snapshot expired")
}

// CandidatesFromIndex filters and reconstructs OpenVPN/SoftEther Candidate entries from a verified index.
func CandidatesFromIndex(idx *SignedIndexV1, opts FilterOptions, bl *Blacklist) []Candidate {
	if idx == nil || len(idx.Nodes) == 0 {
		return nil
	}
	allowedSet := toUpperSet(opts.AllowedCountries)
	excludedSet := toUpperSet(opts.ExcludedCountries)
	out := make([]Candidate, 0, len(idx.Nodes))

	for _, n := range idx.Nodes {
		if n.URI != "" && (n.TransportKind == "vless_xhttp" || n.TransportKind == "hysteria2" || n.TransportKind == "webtunnel" || n.TransportKind == "trojan") {
			continue // handled as L4/community URIs by Pool
		}
		cc := strings.ToUpper(strings.TrimSpace(n.CC))
		ip := strings.TrimSpace(n.IP)
		if net.ParseIP(ip) == nil || n.Port <= 0 || n.Port > 65535 {
			continue
		}
		if opts.ExcludeTsukuba && IsTsukubaRelay(ip, n.ISP) {
			continue
		}
		if bl != nil && bl.Contains(ip) {
			continue
		}
		if len(allowedSet) > 0 {
			if _, ok := allowedSet[cc]; !ok {
				continue
			}
		}
		if _, banned := excludedSet[cc]; banned {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(n.Proto))
		if proto == "udp" && !opts.IncludeUDP {
			continue
		}
		if proto == "" || proto == "se" {
			proto = "tcp"
		}
		rawOVPN, err := ReconstructOVPNFromPKIRef(n)
		if err != nil || len(rawOVPN) == 0 {
			continue
		}
		id := n.ID
		if id == "" {
			id = ip + ":" + string(rune('0'))
		}
		out = append(out, Candidate{
			ID:            ip + ":" + strconvItoaSafe(n.Port),
			HostName:      "",
			EntryIP:       ip,
			Port:          n.Port,
			Proto:         proto,
			Source:        "cloud_index",
			CountryShort:  cc,
			CountryLong:   n.Country,
			Score:         int64(n.CleanOracles)*100_000 + int64(n.SpeedKbps)*100,
			CatalogPingMs: n.PingMs,
			SpeedBps:      int64(n.SpeedKbps) * 1000,
			Operator:      n.ISP,
			OVPNRaw:       rawOVPN,
		})
	}
	return out
}

func strconvItoaSafe(v int) string {
	if v <= 0 {
		return "0"
	}
	var buf [12]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// LoadSignedIndex attempts to load and verify SignedIndexV1 from explicit local file, configured HTTPS URLs,
// or previously cached DataDir snapshot, returning the verified index and its source description.
func LoadSignedIndex(ctx context.Context, opts FilterOptions, cachePath string) (*SignedIndexV1, string, error) {
	return LoadSignedIndexWithDialer(ctx, opts, cachePath, nil)
}

// LoadSignedIndexWithDialer extends LoadSignedIndex with an optional custom dialer (e.g. active VPN pool)
// and a bounded Ed25519-verified soft-stale fallback (up to CloudIndexSoftStaleGrace) when no fresh mirror answers.
func LoadSignedIndexWithDialer(
	ctx context.Context,
	opts FilterOptions,
	cachePath string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*SignedIndexV1, string, error) {
	pubKeys := make([]ed25519.PublicKey, 0, 2)
	if strings.TrimSpace(opts.IndexPublicKeyHex) != "" {
		if pk, err := ParseEd25519PublicKeyHex(opts.IndexPublicKeyHex); err == nil {
			pubKeys = append(pubKeys, pk)
		}
	}
	if defPK, err := ParseEd25519PublicKeyHex(DefaultIndexPublicKeyHex); err == nil {
		pubKeys = append(pubKeys, defPK)
	}
	nowUnix := time.Now().Unix()

	indexURLs := opts.IndexURLs
	if len(indexURLs) == 0 {
		indexURLs = DefaultIndexURLs
	}

	var staleIdx *SignedIndexV1
	var staleRaw []byte
	var staleSrc string
	recordStale := func(cand *SignedIndexV1, raw []byte, src string) {
		if cand == nil {
			return
		}
		if staleIdx == nil || cand.GeneratedAtUnix > staleIdx.GeneratedAtUnix {
			staleIdx = cand
			staleRaw = raw
			staleSrc = src
		}
	}

	// 1. Explicit local index file (e.g. CLI generator output or offline bundle)
	if p := strings.TrimSpace(opts.IndexPath); p != "" {
		if raw, err := os.ReadFile(p); err == nil {
			if idx, stale, verr := VerifyAndDecodeIndexWithGrace(raw, pubKeys, nowUnix, CloudIndexSoftStaleGrace); verr == nil {
				if !stale {
					UpdateRUBypassFromIndex(idx)
					persistCachedIndex(cachePath, raw)
					return idx, "local_index:" + filepath.Base(p), nil
				}
				recordStale(idx, raw, "local_index:"+filepath.Base(p))
			}
		}
	}

	// 2. Cached valid signed index (non-expired, or record soft-stale fallback while trying network mirrors)
	if cachePath != "" {
		if raw, err := os.ReadFile(cachePath); err == nil {
			if idx, stale, verr := VerifyAndDecodeIndexWithGrace(raw, pubKeys, nowUnix, CloudIndexSoftStaleGrace); verr == nil {
				if !stale {
					UpdateRUBypassFromIndex(idx)
					// Refresh from HTTPS if age > 10m OR caller explicitly provided a VPN pool dialer to fetch fresh updates.
					if len(indexURLs) == 0 || (dialFn == nil && nowUnix-idx.GeneratedAtUnix < 10*60) {
						return idx, "cached_index", nil
					}
					if netIdx, netSrc, _, _ := fetchSignedIndexHTTP(ctx, indexURLs, pubKeys, nowUnix, cachePath, dialFn); netIdx != nil {
						return netIdx, netSrc, nil
					}
					return idx, "cached_index", nil
				}
				recordStale(idx, raw, "cached_index")
			}
		}
	}

	// 3. Configured or default HTTPS mirrors (strict fresh preferred; newest valid soft-stale retained as fallback)
	var lastErr error
	if len(indexURLs) > 0 {
		netIdx, netSrc, netStale, err := fetchSignedIndexHTTP(ctx, indexURLs, pubKeys, nowUnix, cachePath, dialFn)
		if netIdx != nil {
			return netIdx, netSrc, nil
		}
		if netStale.idx != nil {
			recordStale(netStale.idx, netStale.raw, netStale.src)
		}
		lastErr = err
	}

	if staleIdx != nil {
		UpdateRUBypassFromIndex(staleIdx)
		if len(staleRaw) > 0 && staleSrc != "cached_index" {
			persistCachedIndex(cachePath, staleRaw)
		}
		return staleIdx, staleSrc + " [soft-stale]", nil
	}
	if lastErr != nil {
		return nil, "", lastErr
	}
	return nil, "", errors.New("cloud index: no valid signed index available")
}

type staleIndexCandidate struct {
	idx *SignedIndexV1
	raw []byte
	src string
}

func fetchSignedIndexHTTP(
	ctx context.Context,
	urls []string,
	pubKeys []ed25519.PublicKey,
	nowUnix int64,
	cachePath string,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*SignedIndexV1, string, staleIndexCandidate, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	reqTimeout := 3500 * time.Millisecond
	if dialFn != nil {
		reqTimeout = 5500 * time.Millisecond
	}
	tr := &http.Transport{
		DialContext: func(dCtx context.Context, network, address string) (net.Conn, error) {
			return netbridge.DirectDialContext(dCtx, 4*time.Second, 20*time.Second, network, address)
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: reqTimeout,
	}
	if dialFn != nil {
		tr.DialContext = dialFn
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Timeout: reqTimeout, Transport: tr}

	var lastErr error
	var bestStale staleIndexCandidate
	for _, rawURL := range urls {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		u := strings.TrimSpace(rawURL)
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := hc.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if rerr != nil || resp.StatusCode != http.StatusOK {
			if rerr != nil {
				lastErr = rerr
			} else {
				lastErr = errors.New(resp.Status)
			}
			continue
		}
		idx, stale, verr := VerifyAndDecodeIndexWithGrace(body, pubKeys, nowUnix, CloudIndexSoftStaleGrace)
		if verr != nil {
			lastErr = verr
			continue
		}
		if stale {
			if bestStale.idx == nil || idx.GeneratedAtUnix > bestStale.idx.GeneratedAtUnix {
				bestStale = staleIndexCandidate{idx: idx, raw: body, src: u}
			}
			lastErr = errors.New("cloud index: snapshot expired")
			continue
		}
		UpdateRUBypassFromIndex(idx)
		persistCachedIndex(cachePath, body)
		return idx, u, bestStale, nil
	}
	return nil, "", bestStale, lastErr
}

func persistCachedIndex(cachePath string, raw []byte) {
	if cachePath == "" || len(raw) == 0 {
		return
	}
	_ = os.MkdirAll(filepath.Dir(cachePath), 0o755)
	_ = os.WriteFile(cachePath, raw, 0o600)
}
