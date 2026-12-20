package transport

import (
	"context"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	wgConstruction = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier   = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMac1    = "mac1----"
	wgLabelCookie  = "cookie--"
	wgTai64nOffset = uint64(0x400000000000000a)

	wgHandshakeInitiationSize = 148
	wgHandshakeResponseSize   = 92
	wgCookieReplySize         = 64
	wgReplayWindowBits        = 2048
	wgRekeyAfterTime          = 120 * time.Second
	wgRejectAfterTime         = 180 * time.Second
	wgCookieValidPeriod       = 120 * time.Second
)

var (
	wgChainInit [32]byte
	wgHashInit  [32]byte
	wgBatchRe   = regexp.MustCompile(`(?im)^\s*\[Interface\]`)
	wgZeroPSK   [32]byte
	wgZeroNonce [12]byte
)

func init() {
	wgChainInit = blake2sHash([]byte(wgConstruction))
	wgHashInit = blake2sHash(wgChainInit[:], []byte(wgIdentifier))
}

// WireGuardConfig holds standard WireGuard, AmneziaWG (1.0/1.5/2.0/3.0), and Cloudflare WARP-AWG peer parameters.
type WireGuardConfig struct {
	Name          string
	SourceKind    string // "wireguard" | "warp_awg"
	PrivateKey    [32]byte
	PublicKey     [32]byte
	PeerPublicKey [32]byte
	PresharedKey  [32]byte
	HasPSK        bool
	LocalIPv4     netip.Addr
	DNSServers    []netip.Addr
	MTU           int
	Endpoint      string
	KeepaliveSec  int
	HasReserved   bool
	Reserved      [3]byte
	Trusted       bool
	SkipObfs      bool // disable QUIC CPS/junk priming when tunneling inside an already-encrypted carrier slot

	// AmneziaWG 1.0 / 1.5 / 2.0 obfuscation & CPS parameters.
	Jc    int
	Jmin  int
	Jmax  int
	S1    int
	S2    int
	S3    int
	S4    int
	H1Min uint32
	H1Max uint32
	H2Min uint32
	H2Max uint32
	H3Min uint32
	H3Max uint32
	H4Min uint32
	H4Max uint32
	I1    string
	I2    string
	I3    string
	I4    string
	I5    string
	I1SNI string
}

// HasAmneziaObfs returns true if any WireGuard packet obfuscation (Jc, S1..S4, H1..H4, I1..I5) is active.
func (c *WireGuardConfig) HasAmneziaObfs() bool {
	if c == nil {
		return false
	}
	return c.Jc > 0 || c.S1 > 0 || c.S2 > 0 || c.S3 > 0 || c.S4 > 0 ||
		c.H1Min != 1 || c.H1Max != 1 || c.H2Min != 2 || c.H2Max != 2 ||
		c.H3Min != 3 || c.H3Max != 3 || c.H4Min != 4 || c.H4Max != 4 ||
		strings.TrimSpace(c.I1) != "" || strings.TrimSpace(c.I2) != "" ||
		strings.TrimSpace(c.I3) != "" || strings.TrimSpace(c.I4) != "" || strings.TrimSpace(c.I5) != ""
}

// SplitWireGuardConfBatch splits pasted text containing one or multiple WireGuard / AmneziaWG .conf profiles.
func SplitWireGuardConfBatch(raw string) []string {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	norm = strings.TrimSpace(norm)
	if norm == "" {
		return nil
	}
	var rawBlocks []string
	if strings.Contains(norm, "===RESIGATE_WG===") {
		rawBlocks = strings.Split(norm, "===RESIGATE_WG===")
	} else {
		locs := wgBatchRe.FindAllStringIndex(norm, -1)
		if len(locs) <= 1 {
			rawBlocks = []string{norm}
		} else {
			for i := 0; i < len(locs); i++ {
				start := locs[i][0]
				end := len(norm)
				if i+1 < len(locs) {
					end = locs[i+1][0]
				}
				rawBlocks = append(rawBlocks, norm[start:end])
			}
		}
	}
	out := make([]string, 0, len(rawBlocks))
	for _, blk := range rawBlocks {
		if trimmed := strings.TrimSpace(blk); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// ParseWireGuardConf parses standard WireGuard and AmneziaWG (1.0/1.5/2.0/3.0/3.1) .conf INI files,
// ignoring unknown client metadata keys (e.g. ContentPaddingAddition, DisableCookies, RandomTrailers).
func ParseWireGuardConf(raw string) (*WireGuardConfig, error) {
	cfg := &WireGuardConfig{
		SourceKind:   "wireguard",
		LocalIPv4:    netip.MustParseAddr("172.16.0.2"),
		DNSServers:   []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")},
		MTU:          1280,
		KeepaliveSec: 25,
		H1Min:        1, H1Max: 1,
		H2Min: 2, H2Max: 2,
		H3Min: 3, H3Max: 3,
		H4Min: 4, H4Max: 4,
		Trusted: true,
	}

	section := ""
	hasPriv := false
	hasPeerPub := false
	seenName := false
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "#") || strings.HasPrefix(s, ";") {
			if !seenName {
				note := strings.TrimSpace(strings.TrimLeft(s, "#;"))
				if note != "" && len(note) <= 64 {
					cfg.Name = note
					seenName = true
				}
			}
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			section = strings.ToLower(strings.TrimSpace(s[1 : len(s)-1]))
			continue
		}
		// Strip trailing inline comments unless inside an I1..I5 CPS spec.
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		val := strings.TrimSpace(s[eq+1:])
		if !strings.HasPrefix(key, "i") || len(key) != 2 {
			if hashIdx := strings.IndexByte(val, '#'); hashIdx >= 0 {
				val = strings.TrimSpace(val[:hashIdx])
			}
		}

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				k, err := decodeWGKey32(val)
				if err != nil {
					return nil, fmt.Errorf("wireguard invalid PrivateKey: %w", err)
				}
				k[0] &= 248
				k[31] = (k[31] & 127) | 64
				pub, err := curve25519.X25519(k[:], curve25519.Basepoint)
				if err != nil {
					return nil, fmt.Errorf("wireguard derive public key: %w", err)
				}
				cfg.PrivateKey = k
				copy(cfg.PublicKey[:], pub)
				hasPriv = true
			case "address":
				for _, part := range strings.Split(val, ",") {
					ipStr := strings.TrimSpace(strings.SplitN(part, "/", 2)[0])
					if ip, err := netip.ParseAddr(ipStr); err == nil && ip.Unmap().Is4() {
						cfg.LocalIPv4 = ip.Unmap()
						break
					}
				}
			case "dns":
				var dnsList []netip.Addr
				for _, part := range strings.Split(val, ",") {
					ipStr := strings.TrimSpace(part)
					if ip, err := netip.ParseAddr(ipStr); err == nil && ip.Unmap().Is4() {
						dnsList = append(dnsList, ip.Unmap())
					}
				}
				if len(dnsList) > 0 {
					cfg.DNSServers = dnsList
				}
			case "mtu":
				if v, err := strconv.Atoi(val); err == nil && v >= 1200 && v <= 1460 {
					cfg.MTU = v
				}
			case "jc":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 {
					if v > 32 {
						v = 32
					}
					cfg.Jc = v
				}
			case "jmin":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 {
					cfg.Jmin = v
				}
			case "jmax":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 {
					if v > 1280 {
						v = 1280
					}
					cfg.Jmax = v
				}
			case "s1":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 && v <= 512 {
					cfg.S1 = v
				}
			case "s2":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 && v <= 512 {
					cfg.S2 = v
				}
			case "s3":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 && v <= 512 {
					cfg.S3 = v
				}
			case "s4":
				if v, err := strconv.Atoi(val); err == nil && v >= 0 && v <= 512 {
					cfg.S4 = v
				}
			case "h1":
				cfg.H1Min, cfg.H1Max = parseHRange(val, 1)
			case "h2":
				cfg.H2Min, cfg.H2Max = parseHRange(val, 2)
			case "h3":
				cfg.H3Min, cfg.H3Max = parseHRange(val, 3)
			case "h4":
				cfg.H4Min, cfg.H4Max = parseHRange(val, 4)
			case "i1":
				cfg.I1 = val
			case "i2":
				cfg.I2 = val
			case "i3":
				cfg.I3 = val
			case "i4":
				cfg.I4 = val
			case "i5":
				cfg.I5 = val
			}
		case "peer":
			switch key {
			case "publickey":
				k, err := decodeWGKey32(val)
				if err != nil {
					return nil, fmt.Errorf("wireguard invalid peer PublicKey: %w", err)
				}
				cfg.PeerPublicKey = k
				hasPeerPub = true
			case "presharedkey":
				if k, err := decodeWGKey32(val); err == nil {
					cfg.PresharedKey = k
					cfg.HasPSK = true
				}
			case "endpoint":
				host, portStr, err := net.SplitHostPort(val)
				if err != nil || strings.TrimSpace(host) == "" {
					return nil, fmt.Errorf("wireguard invalid Endpoint %q", val)
				}
				p, err := strconv.Atoi(portStr)
				if err != nil || p <= 0 || p > 65535 {
					return nil, fmt.Errorf("wireguard invalid Endpoint port %q", portStr)
				}
				cfg.Endpoint = net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(p))
			case "persistentkeepalive":
				if v, err := strconv.Atoi(val); err == nil && v > 0 {
					cfg.KeepaliveSec = v
				}
			case "reserved":
				if res, ok := parseWGReserved(val); ok {
					cfg.HasReserved = true
					cfg.Reserved = res
				}
			}
		}
	}

	if !hasPriv {
		return nil, errors.New("wireguard .conf missing [Interface] PrivateKey")
	}
	if !hasPeerPub {
		return nil, errors.New("wireguard .conf missing [Peer] PublicKey")
	}
	if cfg.Endpoint == "" {
		return nil, errors.New("wireguard .conf missing [Peer] Endpoint")
	}
	if cfg.Jmax > 0 && cfg.Jmin > cfg.Jmax {
		cfg.Jmin = cfg.Jmax
	}
	return cfg, nil
}

func decodeWGKey32(raw string) ([32]byte, error) {
	var out [32]byte
	s := strings.TrimSpace(raw)
	b, err := decodeFlexibleBase64(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("expected 32-byte base64 key")
	}
	copy(out[:], b)
	return out, nil
}

func parseHRange(val string, defVal uint32) (uint32, uint32) {
	s := strings.TrimSpace(val)
	if dash := strings.IndexByte(s, '-'); dash > 0 {
		lo, err1 := strconv.ParseUint(strings.TrimSpace(s[:dash]), 10, 32)
		hi, err2 := strconv.ParseUint(strings.TrimSpace(s[dash+1:]), 10, 32)
		if err1 == nil && err2 == nil && lo > 0 && hi >= lo {
			return uint32(lo), uint32(hi)
		}
	}
	if v, err := strconv.ParseUint(s, 10, 32); err == nil && v > 0 {
		return uint32(v), uint32(v)
	}
	return defVal, defVal
}

func parseWGReserved(val string) ([3]byte, bool) {
	var res [3]byte
	clean := strings.TrimSpace(strings.Trim(val, "[]\"'"))
	if clean == "" {
		return res, false
	}
	if strings.Contains(clean, ",") {
		parts := strings.Split(clean, ",")
		if len(parts) != 3 {
			return res, false
		}
		for i := 0; i < 3; i++ {
			v, err := strconv.Atoi(strings.TrimSpace(parts[i]))
			if err != nil || v < 0 || v > 255 {
				return res, false
			}
			res[i] = byte(v)
		}
		return res, true
	}
	b, err := decodeFlexibleBase64(clean)
	if err == nil && len(b) == 3 {
		copy(res[:], b)
		return res, true
	}
	return res, false
}

// CompileCPSPacket compiles an AmneziaWG 2.0/3.0 CPS packet template (supporting
// <b 0x...>, <r N>, <rc N>, <rd N>, <t>, and <c> tags).
func CompileCPSPacket(spec string, counter uint32) ([]byte, error) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil, nil
	}
	const maxCPSBytes = 4096
	var out []byte
	for i := 0; i < len(s); {
		if s[i] != '<' {
			// Skip whitespace between tags.
			if s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' {
				i++
				continue
			}
			return nil, fmt.Errorf("cps unexpected char %q at offset %d", s[i], i)
		}
		end := strings.IndexByte(s[i+1:], '>')
		if end < 0 {
			return nil, errors.New("cps unterminated '<' tag")
		}
		tag := strings.TrimSpace(s[i+1 : i+1+end])
		i = i + 1 + end + 1

		fields := strings.Fields(tag)
		if len(fields) == 0 {
			continue
		}
		op := strings.ToLower(fields[0])
		switch op {
		case "b":
			if len(fields) < 2 {
				return nil, errors.New("cps <b> tag missing hex argument")
			}
			hexStr := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(fields[1]), "0x"), "0X")
			if len(hexStr)%2 != 0 {
				return nil, errors.New("cps <b> hex length must be even")
			}
			b, err := hex.DecodeString(hexStr)
			if err != nil {
				return nil, fmt.Errorf("cps <b> hex: %w", err)
			}
			out = append(out, b...)
		case "r":
			n, err := parseCPSCount(fields, maxCPSBytes-len(out))
			if err != nil {
				return nil, err
			}
			buf := make([]byte, n)
			_, _ = rand.Read(buf)
			out = append(out, buf...)
		case "rc":
			n, err := parseCPSCount(fields, maxCPSBytes-len(out))
			if err != nil {
				return nil, err
			}
			const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
			buf := make([]byte, n)
			var rb [64]byte
			for off := 0; off < n; {
				_, _ = rand.Read(rb[:])
				for j := 0; j < len(rb) && off < n; j++ {
					buf[off] = alpha[int(rb[j])%len(alpha)]
					off++
				}
			}
			out = append(out, buf...)
		case "rd":
			n, err := parseCPSCount(fields, maxCPSBytes-len(out))
			if err != nil {
				return nil, err
			}
			buf := make([]byte, n)
			var rb [64]byte
			for off := 0; off < n; {
				_, _ = rand.Read(rb[:])
				for j := 0; j < len(rb) && off < n; j++ {
					buf[off] = '0' + rb[j]%10
					off++
				}
			}
			out = append(out, buf...)
		case "t":
			var ts [4]byte
			binary.BigEndian.PutUint32(ts[:], uint32(time.Now().Unix()))
			out = append(out, ts[:]...)
		case "c":
			var ctr [4]byte
			binary.BigEndian.PutUint32(ctr[:], counter)
			out = append(out, ctr[:]...)
		default:
			return nil, fmt.Errorf("cps unknown tag <%s>", op)
		}
		if len(out) > maxCPSBytes {
			return out[:maxCPSBytes], nil
		}
	}
	return out, nil
}

func parseCPSCount(fields []string, remaining int) (int, error) {
	if len(fields) < 2 {
		return 0, errors.New("cps length tag missing count")
	}
	n, err := strconv.Atoi(fields[1])
	if err != nil || n < 0 {
		return 0, fmt.Errorf("cps invalid count %q", fields[1])
	}
	if n > remaining {
		n = remaining
	}
	return n, nil
}

// BuildQUICInitialCPS constructs a 1200-byte QUIC v1 Long Header Initial datagram carrying
// an embedded TLS ClientHello SNI extension so DPI classifies the UDP 5-tuple as QUIC.
func BuildQUICInitialCPS(sni string) []byte {
	targetSNI := strings.TrimSpace(sni)
	if targetSNI == "" {
		choices := []string{"www.w3.org", "apteka.ru", "rutube.ru"}
		var idx [1]byte
		_, _ = rand.Read(idx[:])
		targetSNI = choices[int(idx[0])%len(choices)]
	}
	pkt := make([]byte, 1200)
	_, _ = rand.Read(pkt)
	pkt[0] = 0xc3                    // Long Header (0x80) + Fixed (0x40) + Initial (0x00) + 4B pkt num len
	pkt[1], pkt[2], pkt[3], pkt[4] = 0x00, 0x00, 0x00, 0x01 // QUIC v1
	pkt[5] = 0x08                    // DCID Len = 8
	// pkt[6:14] DCID random
	pkt[14] = 0x00                   // SCID Len = 0
	pkt[15] = 0x00                   // Token Len = 0 (varint)
	// Length (2-byte varint for ~1182 remaining bytes -> 0x40 | hi, lo)
	rem := 1200 - 18
	pkt[16] = 0x40 | byte(rem>>8)
	pkt[17] = byte(rem)
	// Embed recognizable CRYPTO frame + TLS ClientHello SNI bytes so heuristic QUIC/SNI classifiers see targetSNI.
	sniLen := len(targetSNI)
	if 48+sniLen < len(pkt) {
		pkt[22] = 0x06 // QUIC CRYPTO frame
		pkt[25] = 0x01 // TLS Handshake ClientHello
		pkt[30] = 0x03
		pkt[31] = 0x03 // Legacy version 0x0303
		// SNI extension marker: type 0x0000, server_name_list
		ext := pkt[40:]
		binary.BigEndian.PutUint16(ext[0:2], 0x0000)
		binary.BigEndian.PutUint16(ext[2:4], uint16(sniLen+5))
		binary.BigEndian.PutUint16(ext[4:6], uint16(sniLen+3))
		ext[6] = 0x00 // host_name
		binary.BigEndian.PutUint16(ext[7:9], uint16(sniLen))
		copy(ext[9:], targetSNI)
	}
	return pkt
}

type wgSession struct {
	localIndex  uint32
	peerIndex   uint32
	sendAEAD    cipher.AEAD
	recvAEAD    cipher.AEAD
	sendCounter atomic.Uint64
	createdAt   time.Time

	replayMu   sync.Mutex
	replayMax  uint64
	replayMask [wgReplayWindowBits / 64]uint64
}

func newWGSession(localIdx, peerIdx uint32, sendKey, recvKey [32]byte) (*wgSession, error) {
	sa, err := chacha20poly1305.New(sendKey[:])
	if err != nil {
		return nil, err
	}
	ra, err := chacha20poly1305.New(recvKey[:])
	if err != nil {
		return nil, err
	}
	return &wgSession{
		localIndex: localIdx,
		peerIndex:  peerIdx,
		sendAEAD:   sa,
		recvAEAD:   ra,
		createdAt:  time.Now(),
	}, nil
}

func (s *wgSession) checkAndRecordReplay(counter uint64) bool {
	s.replayMu.Lock()
	defer s.replayMu.Unlock()
	if counter > s.replayMax {
		diff := counter - s.replayMax
		if diff >= wgReplayWindowBits {
			clear(s.replayMask[:])
		} else {
			wordShift := int(diff / 64)
			bitShift := uint(diff % 64)
			n := len(s.replayMask)
			if wordShift > 0 {
				for i := n - 1; i >= wordShift; i-- {
					s.replayMask[i] = s.replayMask[i-wordShift]
				}
				for i := 0; i < wordShift; i++ {
					s.replayMask[i] = 0
				}
			}
			if bitShift > 0 {
				for i := n - 1; i > 0; i-- {
					s.replayMask[i] = (s.replayMask[i] << bitShift) | (s.replayMask[i-1] >> (64 - bitShift))
				}
				s.replayMask[0] <<= bitShift
			}
		}
		s.replayMax = counter
		s.replayMask[0] |= 1
		return true
	}
	diff := s.replayMax - counter
	if diff >= wgReplayWindowBits {
		return false
	}
	word := int(diff / 64)
	bit := uint64(1) << (diff % 64)
	if (s.replayMask[word] & bit) != 0 {
		return false
	}
	s.replayMask[word] |= bit
	return true
}

// WireGuardSlot implements TransportSlot, RawL3Transport, and PowerIdleController
// as a pure-Go WireGuard + AmneziaWG (AWG 1.0/1.5/2.0) + WARP-AWG tunnel driver.
type WireGuardSlot struct {
	id        uint64
	cfg       *WireGuardConfig
	l3        *L3Stack
	udpConn   net.Conn
	endpoint  string
	mac1Key   [32]byte
	cookieKey [32]byte

	hsMu       sync.Mutex
	curHS      *wgHandshakeState
	cookie     [16]byte
	cookieExp  time.Time
	taiMu      sync.Mutex
	lastTaiSec uint64
	lastTaiNs  uint32
	cpsCounter atomic.Uint32

	sessMu   sync.RWMutex
	curSess  *wgSession
	prevSess *wgSession

	natMu    sync.RWMutex
	natDemux func([]byte) bool

	lastRxUnix atomic.Int64
	txBytes    atomic.Uint64
	rxBytes    atomic.Uint64
	powerIdle  atomic.Bool
	alive      atomic.Bool
	hsReadyCh  chan struct{}
	doneCh     chan struct{}
	wakeCh     chan struct{}
	closeOnce  sync.Once
}

type wgHandshakeState struct {
	senderIndex uint32
	eiPriv      [32]byte
	eiPub       [32]byte
	chainKey    [32]byte
	hash        [32]byte
	lastMac1    [16]byte
}

// ConnectWireGuardSlot opens a connected WireGuard / AmneziaWG / WARP-AWG slot directly over WAN UDP.
func ConnectWireGuardSlot(ctx context.Context, cfg *WireGuardConfig) (*WireGuardSlot, error) {
	return ConnectWireGuardSlotWithDialer(ctx, cfg, nil)
}

// ConnectWireGuardSlotWithDialer opens a WireGuard / AmneziaWG / WARP-AWG slot using either direct WAN UDP
// (dialFn==nil) or a caller-provided UDP dialer (e.g. inside an active non-WARP pool slot for Tier 4 WARP).
func ConnectWireGuardSlotWithDialer(
	ctx context.Context,
	cfg *WireGuardConfig,
	dialFn func(context.Context, string, string) (net.Conn, error),
) (*WireGuardSlot, error) {
	if cfg == nil {
		return nil, errors.New("nil wireguard config")
	}
	l3, err := NewL3Stack(cfg.LocalIPv4, cfg.DNSServers, cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf("wireguard l3stack: %w", err)
	}
	var udpConn net.Conn
	if dialFn != nil {
		udpConn, err = dialFn(ctx, "udp", cfg.Endpoint)
	} else {
		d := net.Dialer{Timeout: 4 * time.Second}
		udpConn, err = d.DialContext(ctx, "udp", cfg.Endpoint)
	}
	if err != nil {
		l3.Close()
		return nil, fmt.Errorf("wireguard udp dial %s: %w", cfg.Endpoint, err)
	}

	ws := &WireGuardSlot{
		id:        NextSlotID(),
		cfg:       cfg,
		l3:        l3,
		udpConn:   udpConn,
		endpoint:  cfg.Endpoint,
		mac1Key:   blake2sHash([]byte(wgLabelMac1), cfg.PeerPublicKey[:]),
		cookieKey: blake2sHash([]byte(wgLabelCookie), cfg.PeerPublicKey[:]),
		hsReadyCh: make(chan struct{}),
		doneCh:    make(chan struct{}),
		wakeCh:    make(chan struct{}, 1),
	}
	ws.alive.Store(true)

	go ws.recvLoop()
	if err := ws.doHandshake(ctx); err != nil {
		_ = ws.Close()
		return nil, err
	}
	ws.lastRxUnix.Store(time.Now().Unix())
	// Confirm session with an empty keepalive frame immediately (WireGuard spec §6.1).
	_ = ws.sendEncryptedPayload(nil)

	go ws.outboundLoop()
	go ws.maintenanceLoop()
	return ws, nil
}

func (w *WireGuardSlot) ID() uint64       { return w.id }
func (w *WireGuardSlot) Endpoint() string { return w.endpoint }
func (w *WireGuardSlot) MTU() int {
	if w.cfg != nil && w.cfg.MTU >= 1200 {
		return w.cfg.MTU
	}
	return 1280
}
func (w *WireGuardSlot) TransportKind() string {
	if w.cfg != nil && strings.EqualFold(w.cfg.SourceKind, "warp_awg") {
		return "warp_awg"
	}
	return "wireguard"
}
func (w *WireGuardSlot) ProtocolBadge() string {
	if w.cfg != nil && strings.EqualFold(w.cfg.SourceKind, "warp_awg") {
		return "WARP-AWG"
	}
	if w.cfg != nil && w.cfg.HasAmneziaObfs() {
		return "AWG"
	}
	return "WG"
}
func (w *WireGuardSlot) Stats() (uint64, uint64) {
	return w.txBytes.Load(), w.rxBytes.Load()
}
func (w *WireGuardSlot) Alive() bool         { return w.alive.Load() }
func (w *WireGuardSlot) Done() <-chan struct{} { return w.doneCh }
func (w *WireGuardSlot) SetPowerIdle(idle bool) {
	prev := w.powerIdle.Swap(idle)
	if prev && !idle && w.wakeCh != nil {
		select {
		case w.wakeCh <- struct{}{}:
		default:
		}
	}
}
func (w *WireGuardSlot) LocalIPv4() [4]byte {
	if w.l3 != nil {
		return w.l3.LocalIPv4()
	}
	return [4]byte{}
}
func (w *WireGuardSlot) SetNATDemux(fn func([]byte) bool) {
	w.natMu.Lock()
	w.natDemux = fn
	w.natMu.Unlock()
}
func (w *WireGuardSlot) SendRawIP(pkt []byte) bool {
	if !w.alive.Load() || len(pkt) == 0 {
		return false
	}
	return w.sendEncryptedPayload(pkt) == nil
}
func (w *WireGuardSlot) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !w.alive.Load() || w.l3 == nil {
		return nil, net.ErrClosed
	}
	return w.l3.DialContext(ctx, network, address)
}
func (w *WireGuardSlot) LookupHost(ctx context.Context, host string) ([]string, error) {
	if w.l3 == nil {
		return nil, net.ErrClosed
	}
	return w.l3.LookupHost(ctx, host)
}
func (w *WireGuardSlot) LookupIPv4Cached(host string) ([4]byte, bool) {
	if w.l3 == nil {
		return [4]byte{}, false
	}
	return w.l3.LookupIPv4Cached(host)
}
func (w *WireGuardSlot) ProbeHealth(ctx context.Context, dnsAddrs []netip.Addr) (int, error) {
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

func (w *WireGuardSlot) Close() error {
	w.closeOnce.Do(func() {
		w.alive.Store(false)
		close(w.doneCh)
		if w.udpConn != nil {
			_ = w.udpConn.Close()
		}
		if w.l3 != nil {
			w.l3.Close()
		}
	})
	return nil
}

func (w *WireGuardSlot) sendInitiationObfs() {
	if w.cfg == nil || w.cfg.SkipObfs {
		return
	}
	specs := []string{w.cfg.I1, w.cfg.I2, w.cfg.I3, w.cfg.I4, w.cfg.I5}
	sentI1 := false
	for idx, sp := range specs {
		if strings.TrimSpace(sp) == "" {
			continue
		}
		if idx == 0 {
			sentI1 = true
		}
		if pkt, err := CompileCPSPacket(sp, w.cpsCounter.Add(1)); err == nil && len(pkt) > 0 {
			if n, werr := w.udpConn.Write(pkt); werr == nil {
				w.txBytes.Add(uint64(n))
			}
		}
	}
	if !sentI1 && strings.EqualFold(w.cfg.SourceKind, "warp_awg") {
		pkt := BuildQUICInitialCPS(w.cfg.I1SNI)
		if n, werr := w.udpConn.Write(pkt); werr == nil {
			w.txBytes.Add(uint64(n))
		}
	}
	jc := w.cfg.Jc
	if jc > 16 {
		jc = 16
	}
	if jc > 0 {
		jmin, jmax := w.cfg.Jmin, w.cfg.Jmax
		if jmax <= 0 {
			jmax = 80
		}
		if jmin > jmax {
			jmin = jmax
		}
		for i := 0; i < jc; i++ {
			sz := jmin
			if jmax > jmin {
				var rb [2]byte
				_, _ = rand.Read(rb[:])
				sz += int(binary.BigEndian.Uint16(rb[:])) % (jmax - jmin + 1)
			}
			if sz <= 0 {
				sz = 32
			}
			junk := make([]byte, sz)
			_, _ = rand.Read(junk)
			if n, werr := w.udpConn.Write(junk); werr == nil {
				w.txBytes.Add(uint64(n))
			}
		}
	}
}

func (w *WireGuardSlot) nextTAI64N() [12]byte {
	w.taiMu.Lock()
	defer w.taiMu.Unlock()
	now := time.Now().UTC()
	sec := wgTai64nOffset + uint64(now.Unix())
	nsec := uint32(now.Nanosecond())
	if sec < w.lastTaiSec || (sec == w.lastTaiSec && nsec <= w.lastTaiNs) {
		sec = w.lastTaiSec
		nsec = w.lastTaiNs + 1
		if nsec >= 1_000_000_000 {
			sec++
			nsec = 0
		}
	}
	w.lastTaiSec = sec
	w.lastTaiNs = nsec
	var out [12]byte
	binary.BigEndian.PutUint64(out[0:8], sec)
	binary.BigEndian.PutUint32(out[8:12], nsec)
	return out
}

func (w *WireGuardSlot) buildInitiationPacket() ([]byte, error) {
	var eiPriv [32]byte
	if _, err := rand.Read(eiPriv[:]); err != nil {
		return nil, err
	}
	eiPriv[0] &= 248
	eiPriv[31] = (eiPriv[31] & 127) | 64
	eiPubSlice, err := curve25519.X25519(eiPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	var eiPub [32]byte
	copy(eiPub[:], eiPubSlice)

	var idxBytes [4]byte
	_, _ = rand.Read(idxBytes[:])
	senderIdx := binary.LittleEndian.Uint32(idxBytes[:])
	if senderIdx == 0 {
		senderIdx = 1
	}

	c := wgChainInit
	h := blake2sHash(wgHashInit[:], w.cfg.PeerPublicKey[:])
	c = kdf1(c[:], eiPub[:])
	h = blake2sHash(h[:], eiPub[:])

	ss, err := curve25519.X25519(eiPriv[:], w.cfg.PeerPublicKey[:])
	if err != nil {
		return nil, err
	}
	var k [32]byte
	c, k = kdf2(c[:], ss)
	encStatic := sealWG(k, w.cfg.PublicKey[:], h[:])
	h = blake2sHash(h[:], encStatic)

	ss2, err := curve25519.X25519(w.cfg.PrivateKey[:], w.cfg.PeerPublicKey[:])
	if err != nil {
		return nil, err
	}
	c, k = kdf2(c[:], ss2)
	ts := w.nextTAI64N()
	encTS := sealWG(k, ts[:], h[:])
	h = blake2sHash(h[:], encTS)

	var msg [wgHandshakeInitiationSize]byte
	h1 := pickHVal(w.cfg.H1Min, w.cfg.H1Max)
	binary.LittleEndian.PutUint32(msg[0:4], h1)
	binary.LittleEndian.PutUint32(msg[4:8], senderIdx)
	copy(msg[8:40], eiPub[:])
	copy(msg[40:88], encStatic)
	copy(msg[88:116], encTS)

	mac1 := blake2sMAC16(w.mac1Key[:], msg[:116])
	copy(msg[116:132], mac1[:])

	w.hsMu.Lock()
	if !w.cookieExp.IsZero() && time.Now().Before(w.cookieExp) {
		mac2 := blake2sMAC16(w.cookie[:], msg[:132])
		copy(msg[132:148], mac2[:])
	}
	w.curHS = &wgHandshakeState{
		senderIndex: senderIdx,
		eiPriv:      eiPriv,
		eiPub:       eiPub,
		chainKey:    c,
		hash:        h,
		lastMac1:    mac1,
	}
	w.hsMu.Unlock()

	// Patch Cloudflare WARP 3-byte client_id into msg[1:4] ONLY AFTER mac1/mac2 computation.
	if w.cfg.HasReserved && h1 <= 255 {
		copy(msg[1:4], w.cfg.Reserved[:])
	}
	if w.cfg.S1 > 0 {
		out := make([]byte, w.cfg.S1+len(msg))
		_, _ = rand.Read(out[:w.cfg.S1])
		copy(out[w.cfg.S1:], msg[:])
		return out, nil
	}
	return msg[:], nil
}

func (w *WireGuardSlot) doHandshake(ctx context.Context) error {
	readyCh := make(chan struct{}, 1)
	w.hsMu.Lock()
	w.hsReadyCh = readyCh
	w.hsMu.Unlock()

	deadline := time.Now().Add(4200 * time.Millisecond)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	for attempt := 0; attempt < 3; attempt++ {
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		w.sendInitiationObfs()
		pkt, err := w.buildInitiationPacket()
		if err != nil {
			return err
		}
		if n, werr := w.udpConn.Write(pkt); werr != nil {
			return werr
		} else {
			w.txBytes.Add(uint64(n))
		}
		wait := 1200 * time.Millisecond
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		if wait <= 0 {
			wait = 200 * time.Millisecond
		}
		tm := time.NewTimer(wait)
		select {
		case <-readyCh:
			tm.Stop()
			return nil
		case <-w.doneCh:
			tm.Stop()
			return net.ErrClosed
		case <-ctx.Done():
			tm.Stop()
			return ctx.Err()
		case <-tm.C:
		}
	}
	return errors.New("wireguard handshake timeout")
}

func (w *WireGuardSlot) handleHandshakeResponse(body []byte) bool {
	if len(body) != wgHandshakeResponseSize {
		return false
	}
	peerIdx := binary.LittleEndian.Uint32(body[4:8])
	recvIdx := binary.LittleEndian.Uint32(body[8:12])
	var erPub [32]byte
	copy(erPub[:], body[12:44])

	w.hsMu.Lock()
	hs := w.curHS
	if hs == nil || recvIdx != hs.senderIndex {
		w.hsMu.Unlock()
		return false
	}
	w.hsMu.Unlock()

	c := kdf1(hs.chainKey[:], erPub[:])
	h := blake2sHash(hs.hash[:], erPub[:])
	ss1, err := curve25519.X25519(hs.eiPriv[:], erPub[:])
	if err != nil {
		return false
	}
	c = kdf1(c[:], ss1)
	ss2, err := curve25519.X25519(w.cfg.PrivateKey[:], erPub[:])
	if err != nil {
		return false
	}
	c = kdf1(c[:], ss2)

	psk := wgZeroPSK
	if w.cfg.HasPSK {
		psk = w.cfg.PresharedKey
	}
	c, tau, k := kdf3(c[:], psk[:])
	h = blake2sHash(h[:], tau[:])
	if _, err := openWG(k, body[44:60], h[:]); err != nil {
		return false
	}

	sendKey, recvKey := kdf2(c[:], nil)
	sess, err := newWGSession(hs.senderIndex, peerIdx, sendKey, recvKey)
	if err != nil {
		return false
	}

	w.sessMu.Lock()
	if w.curSess != nil {
		w.prevSess = w.curSess
	}
	w.curSess = sess
	w.sessMu.Unlock()

	w.hsMu.Lock()
	if w.curHS == hs {
		w.curHS = nil
	}
	readyCh := w.hsReadyCh
	w.hsMu.Unlock()

	if readyCh != nil {
		select {
		case readyCh <- struct{}{}:
		default:
		}
	}
	return true
}

func (w *WireGuardSlot) handleCookieReply(body []byte) {
	if len(body) != wgCookieReplySize {
		return
	}
	recvIdx := binary.LittleEndian.Uint32(body[4:8])
	w.hsMu.Lock()
	hs := w.curHS
	if hs == nil || recvIdx != hs.senderIndex {
		w.hsMu.Unlock()
		return
	}
	lastMac1 := hs.lastMac1
	w.hsMu.Unlock()

	aead, err := chacha20poly1305.NewX(w.cookieKey[:])
	if err != nil {
		return
	}
	cookie, err := aead.Open(nil, body[8:32], body[32:64], lastMac1[:])
	if err != nil || len(cookie) != 16 {
		return
	}
	w.hsMu.Lock()
	copy(w.cookie[:], cookie)
	w.cookieExp = time.Now().Add(wgCookieValidPeriod)
	w.hsMu.Unlock()

	// Retry initiation immediately with cookie mac2 attached.
	go func() {
		if pkt, err := w.buildInitiationPacket(); err == nil {
			if n, werr := w.udpConn.Write(pkt); werr == nil {
				w.txBytes.Add(uint64(n))
			}
		}
	}()
}

func (w *WireGuardSlot) recvLoop() {
	buf := make([]byte, 4096)
	for w.alive.Load() {
		n, err := w.udpConn.Read(buf)
		if err != nil {
			_ = w.Close()
			return
		}
		if n <= 0 {
			continue
		}
		w.rxBytes.Add(uint64(n))
		w.lastRxUnix.Store(time.Now().Unix())
		pkt := buf[:n]

		// Try Transport Data (most frequent path).
		if n >= w.cfg.S4+32 {
			body := pkt[w.cfg.S4:]
			if w.matchHeaderType(body[:4], w.cfg.H4Min, w.cfg.H4Max) && w.handleTransportData(body) {
				continue
			}
		}
		// Handshake Response.
		if n == w.cfg.S2+wgHandshakeResponseSize {
			body := pkt[w.cfg.S2:]
			if w.matchHeaderType(body[:4], w.cfg.H2Min, w.cfg.H2Max) {
				w.handleHandshakeResponse(body)
				continue
			}
		}
		// Cookie Reply.
		if n == w.cfg.S3+wgCookieReplySize {
			body := pkt[w.cfg.S3:]
			if w.matchHeaderType(body[:4], w.cfg.H3Min, w.cfg.H3Max) {
				w.handleCookieReply(body)
				continue
			}
		}
	}
}

func (w *WireGuardSlot) matchHeaderType(hdr4 []byte, minV, maxV uint32) bool {
	if len(hdr4) < 4 {
		return false
	}
	if w.cfg.HasReserved && minV <= 255 {
		return hdr4[0] == byte(minV)
	}
	v := binary.LittleEndian.Uint32(hdr4)
	return v >= minV && v <= maxV
}

func (w *WireGuardSlot) handleTransportData(body []byte) bool {
	if len(body) < 32 {
		return false
	}
	recvIdx := binary.LittleEndian.Uint32(body[4:8])
	counter := binary.LittleEndian.Uint64(body[8:16])

	w.sessMu.RLock()
	var sess *wgSession
	if w.curSess != nil && w.curSess.localIndex == recvIdx {
		sess = w.curSess
	} else if w.prevSess != nil && w.prevSess.localIndex == recvIdx {
		sess = w.prevSess
	}
	w.sessMu.RUnlock()
	if sess == nil || time.Since(sess.createdAt) > wgRejectAfterTime {
		return false
	}

	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:12], counter)
	plain, err := sess.recvAEAD.Open(nil, nonce[:], body[16:], nil)
	if err != nil {
		return false
	}
	if !sess.checkAndRecordReplay(counter) {
		return false
	}
	if len(plain) == 0 {
		// 0-byte WireGuard keepalive.
		return true
	}
	ipVer := plain[0] >> 4
	switch ipVer {
	case 4:
		if len(plain) < 20 {
			return true
		}
		totLen := int(binary.BigEndian.Uint16(plain[2:4]))
		if totLen < 20 || totLen > len(plain) {
			return true
		}
		plain = plain[:totLen]
	case 6:
		if len(plain) < 40 {
			return true
		}
		totLen := 40 + int(binary.BigEndian.Uint16(plain[4:6]))
		if totLen < 40 || totLen > len(plain) {
			return true
		}
		plain = plain[:totLen]
	default:
		return true
	}

	w.natMu.RLock()
	demux := w.natDemux
	w.natMu.RUnlock()
	if demux != nil && demux(plain) {
		return true
	}
	if w.l3 != nil {
		w.l3.InjectInbound(plain)
	}
	return true
}

func (w *WireGuardSlot) sendEncryptedPayload(plain []byte) error {
	w.sessMu.RLock()
	sess := w.curSess
	w.sessMu.RUnlock()
	if sess == nil {
		return errors.New("wireguard session not ready")
	}
	if time.Since(sess.createdAt) > wgRejectAfterTime {
		return errors.New("wireguard session expired")
	}

	paddedLen := len(plain)
	if rem := paddedLen % 16; rem != 0 {
		paddedLen += 16 - rem
	}
	s4 := w.cfg.S4
	msgLen := s4 + 16 + paddedLen + 16
	pkt := make([]byte, msgLen)
	if s4 > 0 {
		_, _ = rand.Read(pkt[:s4])
	}
	body := pkt[s4:]
	h4 := pickHVal(w.cfg.H4Min, w.cfg.H4Max)
	binary.LittleEndian.PutUint32(body[0:4], h4)
	if w.cfg.HasReserved && h4 <= 255 {
		copy(body[1:4], w.cfg.Reserved[:])
	}
	binary.LittleEndian.PutUint32(body[4:8], sess.peerIndex)
	cnt := sess.sendCounter.Add(1) - 1
	binary.LittleEndian.PutUint64(body[8:16], cnt)

	var plainBuf []byte
	if paddedLen > 0 {
		plainBuf = make([]byte, paddedLen)
		copy(plainBuf, plain)
	}
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:12], cnt)
	sess.sendAEAD.Seal(body[16:16], nonce[:], plainBuf, nil)

	n, err := w.udpConn.Write(pkt)
	if n > 0 {
		w.txBytes.Add(uint64(n))
	}
	return err
}

func (w *WireGuardSlot) outboundLoop() {
	for w.alive.Load() {
		pkt, ok := w.l3.ReadOutbound(context.Background())
		if !ok {
			return
		}
		view := pkt.ToView()
		raw := view.AsSlice()
		if len(raw) > 0 {
			_ = w.sendEncryptedPayload(raw)
		}
		pkt.DecRef()
	}
}

func (w *WireGuardSlot) maintenanceLoop() {
	kaSec := w.cfg.KeepaliveSec
	if kaSec < 10 {
		kaSec = 25
	}
	kaDur := time.Duration(kaSec) * time.Second
	tm := time.NewTimer(kaDur)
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
				tm.Reset(kaDur)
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
			tm.Reset(kaDur)
		case <-tm.C:
			if !w.powerIdle.Load() && w.alive.Load() {
				w.sessMu.RLock()
				cur := w.curSess
				w.sessMu.RUnlock()
				rehandshaked := false
				if cur != nil && time.Since(cur.createdAt) >= wgRekeyAfterTime {
					rCtx, rCancel := context.WithTimeout(context.Background(), 4*time.Second)
					herr := w.doHandshake(rCtx)
					rCancel()
					if herr != nil {
						if time.Since(cur.createdAt) >= wgRejectAfterTime {
							_ = w.Close()
							return
						}
					} else {
						rehandshaked = true
					}
				}
				if !rehandshaked {
					if lastRx := w.lastRxUnix.Load(); lastRx > 0 && time.Since(time.Unix(lastRx, 0)) >= 90*time.Second {
						rCtx, rCancel := context.WithTimeout(context.Background(), 4*time.Second)
						herr := w.doHandshake(rCtx)
						rCancel()
						if herr != nil {
							_ = w.Close()
							return
						}
					}
				}
				if err := w.sendEncryptedPayload(nil); err != nil && strings.Contains(err.Error(), "expired") {
					_ = w.Close()
					return
				}
			}
			tm.Reset(kaDur)
		}
	}
}

func pickHVal(minV, maxV uint32) uint32 {
	if maxV <= minV {
		return minV
	}
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	span := uint64(maxV) - uint64(minV) + 1
	return minV + uint32(uint64(binary.LittleEndian.Uint32(rb[:]))%span)
}

func blake2sHash(parts ...[]byte) [32]byte {
	h, _ := blake2s.New256(nil)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func blake2sMAC16(key, data []byte) [16]byte {
	h, _ := blake2s.New128(key)
	h.Write(data)
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

func hmacBlake2s(key []byte, parts ...[]byte) [32]byte {
	mac := hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key)
	for _, p := range parts {
		mac.Write(p)
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

func kdf1(key, input []byte) [32]byte {
	prk := hmacBlake2s(key, input)
	t1 := hmacBlake2s(prk[:], []byte{0x01})
	return t1
}

func kdf2(key, input []byte) ([32]byte, [32]byte) {
	prk := hmacBlake2s(key, input)
	t1 := hmacBlake2s(prk[:], []byte{0x01})
	t2 := hmacBlake2s(prk[:], t1[:], []byte{0x02})
	return t1, t2
}

func kdf3(key, input []byte) ([32]byte, [32]byte, [32]byte) {
	prk := hmacBlake2s(key, input)
	t1 := hmacBlake2s(prk[:], []byte{0x01})
	t2 := hmacBlake2s(prk[:], t1[:], []byte{0x02})
	t3 := hmacBlake2s(prk[:], t2[:], []byte{0x03})
	return t1, t2, t3
}

func sealWG(key [32]byte, plain, aad []byte) []byte {
	aead, _ := chacha20poly1305.New(key[:])
	return aead.Seal(nil, wgZeroNonce[:], plain, aad)
}

func openWG(key [32]byte, ct, aad []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, wgZeroNonce[:], ct, aad)
}
