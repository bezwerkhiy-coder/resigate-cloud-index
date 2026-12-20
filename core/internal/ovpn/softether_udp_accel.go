package ovpn

import (
	"bytes"
	"compress/zlib"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// SoftEther VPN UDP Acceleration wire constants verified against upstream
// SoftEtherVPN/src/Cedar/UdpAccel.h and UdpAccel.c (v1 SHA1+RC4 and v2 RFC 8439 ChaCha20-Poly1305).
const (
	seUDPKeySizeV1     = 20
	seUDPIVSizeV1      = 20
	seUDPKeySizeV2     = 128 // First 32 bytes are fed directly to EVP_chacha20_poly1305
	seUDPIVSizeV2      = 12
	seUDPMACSizeV2     = 16
	seUDPHeaderSize    = 4 + 8 + 8 + 2 + 1 // cookie(4) + myTick(8) + yourTick(8) + size(2) + flag(1)
	seUDPMaxPadSize             = 32
	seUDPChameleonInitMaxPad    = 160 // Track A3: wide trailing zero-pad during first 8 UDP packets (early DPI window)
	seUDPChameleonInitMinPad    = 32
	seUDPChameleonInitPktWindow = 8
	seUDPChameleonSteadyMaxPad  = 8 // Track A3: compact steady-state pad (+12B usable payload/pkt vs legacy 32B)
	seUDPMaxPacketSizeWiFi      = 1460 // Fits inside both Ethernet (1472) and PPPoE 1492 (1464) IPv4/UDP payload
	seUDPMaxPacketSizeCell = 1340 // Safe inside LTE/4G ccmni MTU 1400 (1372) and even MTU 1380 (1352) GTP-U
	seUDPMinPacketSize     = 1180 // Lower floor for dynamic EMSGSIZE PMTUD step-down
	seUDPMaxPacketSize     = seUDPMaxPacketSizeWiFi
	seUDPOverheadV2        = seUDPIVSizeV2 + seUDPHeaderSize + seUDPMACSizeV2 // 51 B
	seUDPOverheadV1        = seUDPIVSizeV1 + seUDPHeaderSize + seUDPIVSizeV1  // 63 B
	seUDPWindowMs          = uint64(30_000)
	seUDPStableDelayMs = uint64(1_500) // Require >=1.5s & echoed client tick before offloading TX to UDP
)

var (
	flagSEUDPAccel     atomic.Bool
	flagUDPNetHealth   atomic.Bool
	flagSEUDPCellular  atomic.Bool
	flagSEUDPMaxPkt    atomic.Int32
	flagSEUDPPowerIdle atomic.Bool

	seUDPStatsNegotiated atomic.Uint64
	seUDPStatsActiveNow  atomic.Int64
	seUDPStatsV2Ready    atomic.Uint64
	seUDPStatsV1Ready    atomic.Uint64
	seUDPStatsTxPkts     atomic.Uint64
	seUDPStatsRxPkts     atomic.Uint64

	seUDPBufPool = sync.Pool{
		New: func() any {
			return &seUDPScratch{}
		},
	}
)

type seUDPScratch struct {
	inner [2048]byte
	out   [2048]byte
}

func init() {
	flagSEUDPAccel.Store(true)
	flagUDPNetHealth.Store(true)
	flagSEUDPMaxPkt.Store(seUDPMaxPacketSizeWiFi)
}

// SetSoftEtherUDPNetworkProfile tunes UDP Acceleration datagram ceiling & jitter tolerance
// for cellular LTE (MTU 1380-1400, avoiding GTP-U/CGNAT fragmentation black holes) vs Wi-Fi/TV.
func SetSoftEtherUDPNetworkProfile(profile string) {
	isCell := strings.EqualFold(strings.TrimSpace(profile), "cellular")
	flagSEUDPCellular.Store(isCell)
	if isCell {
		flagSEUDPMaxPkt.Store(seUDPMaxPacketSizeCell)
	} else {
		flagSEUDPMaxPkt.Store(seUDPMaxPacketSizeWiFi)
	}
}

// SoftEtherUDPMaxPacketSize returns the current active IPv4 UDP payload ceiling in bytes.
func SoftEtherUDPMaxPacketSize() int {
	v := int(flagSEUDPMaxPkt.Load())
	if v < seUDPMinPacketSize {
		return seUDPMinPacketSize
	}
	if v > seUDPMaxPacketSizeWiFi {
		return seUDPMaxPacketSizeWiFi
	}
	return v
}

// SetSoftEtherUDPAccelEnabled toggles native SoftEther UDP Acceleration negotiation.
func SetSoftEtherUDPAccelEnabled(enabled bool) {
	flagSEUDPAccel.Store(enabled)
}

// IsSoftEtherUDPAccelEnabled reports whether native SoftEther UDP Acceleration is enabled.
func IsSoftEtherUDPAccelEnabled() bool {
	return flagSEUDPAccel.Load()
}

// SetUDPPathHealthy records the NetProbe hint on whether high-port WAN UDP traffic is passing.
func SetUDPPathHealthy(healthy bool) {
	flagUDPNetHealth.Store(healthy)
}

// SetSoftEtherUDPAccelPowerIdle informs SoftEther UDP Acceleration when the device screen is off / idle.
func SetSoftEtherUDPAccelPowerIdle(idle bool) {
	flagSEUDPPowerIdle.Store(idle)
}

// SoftEtherUDPAccelStats returns cumulative & live SoftEther UDP Acceleration telemetry.
func SoftEtherUDPAccelStats() (negotiated, activeNow, v2Ready, v1Ready, txPkts, rxPkts uint64) {
	cur := seUDPStatsActiveNow.Load()
	if cur < 0 {
		cur = 0
	}
	return seUDPStatsNegotiated.Load(), uint64(cur), seUDPStatsV2Ready.Load(), seUDPStatsV1Ready.Load(),
		seUDPStatsTxPkts.Load(), seUDPStatsRxPkts.Load()
}

// seUDPAccelKeys holds fresh random client material advertised in the SoftEther login PACK.
type seUDPAccelKeys struct {
	conn      *net.UDPConn
	localPort uint16
	keyV1     [seUDPKeySizeV1]byte
	keyV2     [seUDPKeySizeV2]byte
}

func prepareSEUDPAccelSocket() (*seUDPAccelKeys, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, err
	}
	la, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || la.Port <= 0 || la.Port > 65535 {
		_ = conn.Close()
		return nil, errors.New("se udp accel: invalid local port")
	}
	k := &seUDPAccelKeys{
		conn:      conn,
		localPort: uint16(la.Port),
	}
	_, _ = rand.Read(k.keyV1[:])
	_, _ = rand.Read(k.keyV2[:])
	return k, nil
}

func (k *seUDPAccelKeys) close() {
	if k != nil && k.conn != nil {
		_ = k.conn.Close()
	}
}

func (k *seUDPAccelKeys) appendLoginPackElems(elems []packElem) []packElem {
	if k == nil {
		return elems
	}
	var zeroIPv6 [16]byte
	return append(elems,
		packElem{name: "use_udp_acceleration", kind: packInt, i32: 1},
		packElem{name: "udp_acceleration_version", kind: packInt, i32: 2},
		// PackAddIp("udp_acceleration_client_ip", 0.0.0.0) -> server substitutes c->FirstSock->RemoteIP.
		packElem{name: "udp_acceleration_client_ip@ipv6_bool", kind: packInt, i32: 0},
		packElem{name: "udp_acceleration_client_ip@ipv6_array", kind: packData, data: zeroIPv6[:]},
		packElem{name: "udp_acceleration_client_ip@ipv6_scope_id", kind: packInt, i32: 0},
		packElem{name: "udp_acceleration_client_ip", kind: packInt, i32: 0},
		packElem{name: "udp_acceleration_client_port", kind: packInt, i32: uint32(k.localPort)},
		packElem{name: "udp_acceleration_client_key", kind: packData, data: append([]byte(nil), k.keyV1[:]...)},
		packElem{name: "udp_acceleration_client_key_v2", kind: packData, data: append([]byte(nil), k.keyV2[:]...)},
		// Keep v1 HMAC off so SoftEther 4.x Stable uses standard 20-byte zero-verify; v2 uses ChaCha20-Poly1305 AEAD.
		packElem{name: "support_hmac_on_udp_acceleration", kind: packInt, i32: 0},
		packElem{name: "support_udp_accel_fast_disconnect_detect", kind: packInt, i32: 1},
		packElem{name: "udp_acceleration_max_version", kind: packInt, i32: 2},
	)
}

type seUDPAccelCodec struct {
	version    int // 1 (SHA1+RC4) or 2 (ChaCha20-Poly1305 IETF)
	myCookie   uint32
	yourCookie uint32
	myKeyV1    [seUDPKeySizeV1]byte
	yourKeyV1  [seUDPKeySizeV1]byte
	aeadEnc    cipher.AEAD
	aeadDec    cipher.AEAD

	ivMu       sync.Mutex
	nonceBase  [seUDPIVSizeV2]byte
	nonceSeq   uint64
	nextIVV1   [seUDPIVSizeV1]byte
	padSeed    uint64
	padSeq     atomic.Uint64
}

func seUDPFastPadRand(seed, seq uint64) uint64 {
	// SplitMix64 mixing seeded once from CSPRNG; eliminates per-packet crypto/rand syscalls on bulk UDP TX.
	z := seed + seq*0x9e3779b97f4a7c15
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

func newSEUDPAccelCodec(version int, myCookie, yourCookie uint32, myKey, yourKey []byte) (*seUDPAccelCodec, error) {
	if myCookie == 0 || yourCookie == 0 {
		return nil, errors.New("se udp accel: zero cookie")
	}
	c := &seUDPAccelCodec{
		version:    version,
		myCookie:   myCookie,
		yourCookie: yourCookie,
	}
	var seedBuf [8]byte
	_, _ = rand.Read(seedBuf[:])
	c.padSeed = binary.LittleEndian.Uint64(seedBuf[:])
	if version == 2 {
		if len(myKey) < chacha20poly1305.KeySize || len(yourKey) < chacha20poly1305.KeySize {
			return nil, errors.New("se udp accel v2: short key")
		}
		enc, err := chacha20poly1305.New(myKey[:chacha20poly1305.KeySize])
		if err != nil {
			return nil, err
		}
		dec, err := chacha20poly1305.New(yourKey[:chacha20poly1305.KeySize])
		if err != nil {
			return nil, err
		}
		c.aeadEnc = enc
		c.aeadDec = dec
		_, _ = rand.Read(c.nonceBase[:])
		return c, nil
	}
	if version == 1 {
		if len(myKey) < seUDPKeySizeV1 || len(yourKey) < seUDPKeySizeV1 {
			return nil, errors.New("se udp accel v1: short key")
		}
		copy(c.myKeyV1[:], myKey[:seUDPKeySizeV1])
		copy(c.yourKeyV1[:], yourKey[:seUDPKeySizeV1])
		_, _ = rand.Read(c.nextIVV1[:])
		return c, nil
	}
	return nil, errors.New("se udp accel: unsupported version")
}

func seUDPCalcKeyV1(commonKey, iv []byte) [20]byte {
	var tmp [seUDPKeySizeV1 + seUDPIVSizeV1]byte
	copy(tmp[:seUDPKeySizeV1], commonKey[:seUDPKeySizeV1])
	copy(tmp[seUDPKeySizeV1:], iv[:seUDPIVSizeV1])
	return sha1.Sum(tmp[:])
}

// Seal encodes and encrypts a SoftEther UDP Acceleration packet (keepalive when len(payload)==0).
// Wire format matches UdpAccel.c UdpAccelSend() for both v1 and v2.
func (c *seUDPAccelCodec) Seal(payload []byte, flag byte, myTick, yourTick uint64, maxPktSize int) ([]byte, error) {
	return c.sealWithPadBounds(payload, flag, myTick, yourTick, maxPktSize, 0, seUDPMaxPadSize)
}

func (c *seUDPAccelCodec) sealWithPadBounds(payload []byte, flag byte, myTick, yourTick uint64, maxPktSize, minPad, maxPad int) ([]byte, error) {
	out, err := c.sealWithPadBoundsInto(nil, payload, flag, myTick, yourTick, maxPktSize, minPad, maxPad)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *seUDPAccelCodec) sealWithPadBoundsInto(sc *seUDPScratch, payload []byte, flag byte, myTick, yourTick uint64, maxPktSize, minPad, maxPad int) ([]byte, error) {
	if len(payload) > 0xFFFF {
		return nil, errors.New("se udp accel: payload too large")
	}
	if myTick == 0 {
		myTick = 1
	}
	if maxPktSize <= 0 {
		maxPktSize = seUDPMaxPacketSize
	}
	if maxPad < 0 {
		maxPad = 0
	}
	if minPad < 0 {
		minPad = 0
	}
	overhead := seUDPIVSizeV1 + seUDPHeaderSize + seUDPIVSizeV1
	if c.version == 2 {
		overhead = seUDPIVSizeV2 + seUDPHeaderSize + seUDPMACSizeV2
	}
	curTotal := overhead + len(payload)
	padSize := 0
	if curTotal < maxPktSize && maxPad > 0 {
		avail := maxPktSize - curTotal
		if avail > maxPad {
			avail = maxPad
		}
		lo := minPad
		if lo >= avail {
			lo = 0
		}
		span := avail - lo
		if span > 1 {
			r := seUDPFastPadRand(c.padSeed, c.padSeq.Add(1))
			padSize = lo + int(r%uint64(span))
		} else if lo > 0 && lo <= avail {
			padSize = lo
		}
	}

	if c.version == 2 {
		innerLen := seUDPHeaderSize + len(payload) + padSize
		var inner []byte
		if sc != nil && innerLen <= len(sc.inner) {
			inner = sc.inner[:innerLen]
			clear(inner[23:])
		} else {
			inner = make([]byte, innerLen)
		}
		binary.BigEndian.PutUint32(inner[0:4], c.yourCookie)
		binary.BigEndian.PutUint64(inner[4:12], myTick)
		binary.BigEndian.PutUint64(inner[12:20], yourTick)
		binary.BigEndian.PutUint16(inner[20:22], uint16(len(payload)))
		inner[22] = flag
		copy(inner[23:], payload)
		// Trailing padSize bytes are zeroed.

		var iv [seUDPIVSizeV2]byte
		c.ivMu.Lock()
		c.nonceSeq++
		seq := c.nonceSeq
		iv = c.nonceBase
		c.ivMu.Unlock()
		// Counter XOR random base ensures unique nonces across every datagram without blocking on CSPRNG.
		v := binary.BigEndian.Uint64(iv[4:12]) ^ seq
		binary.BigEndian.PutUint64(iv[4:12], v)

		needOut := seUDPIVSizeV2 + innerLen + seUDPMACSizeV2
		var out []byte
		if sc != nil && needOut <= len(sc.out) {
			out = sc.out[:seUDPIVSizeV2]
		} else {
			out = make([]byte, seUDPIVSizeV2, needOut)
		}
		copy(out, iv[:])
		out = c.aeadEnc.Seal(out, iv[:], inner, nil)
		return out, nil
	}

	// Version 1: IV(20) + RC4(SHA1(MyKey||IV), header(23) + payload + zeroPad + zeroVerify(20)).
	// Hold ivMu across encryption + IV chain update so concurrent SendEth/keepalive never reuse an RC4 IV.
	innerLen := seUDPHeaderSize + len(payload) + padSize + seUDPIVSizeV1
	totalOut := seUDPIVSizeV1 + innerLen
	var out []byte
	if sc != nil && totalOut <= len(sc.out) {
		out = sc.out[:totalOut]
		clear(out)
	} else {
		out = make([]byte, totalOut)
	}
	c.ivMu.Lock()
	defer c.ivMu.Unlock()
	iv := c.nextIVV1

	copy(out[:seUDPIVSizeV1], iv[:])
	inner := out[seUDPIVSizeV1:]
	binary.BigEndian.PutUint32(inner[0:4], c.yourCookie)
	binary.BigEndian.PutUint64(inner[4:12], myTick)
	binary.BigEndian.PutUint64(inner[12:20], yourTick)
	binary.BigEndian.PutUint16(inner[20:22], uint16(len(payload)))
	inner[22] = flag
	copy(inner[23:], payload)
	// padSize + 20-byte zero verify trailer remain zero.

	key := seUDPCalcKeyV1(c.myKeyV1[:], iv[:])
	rc, err := rc4.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	rc.XORKeyStream(inner, inner)

	copy(c.nextIVV1[:], out[len(out)-seUDPIVSizeV1:])
	return out, nil
}

// Open authenticates and decrypts a received SoftEther UDP Acceleration packet.
// Returns (payloadCopy, compressedFlag, peerTick, echoedMyTick, ok).
func (c *seUDPAccelCodec) Open(pkt []byte) ([]byte, bool, uint64, uint64, bool) {
	var plain []byte
	if c.version == 2 {
		if len(pkt) < seUDPIVSizeV2+seUDPHeaderSize+seUDPMACSizeV2 {
			return nil, false, 0, 0, false
		}
		iv := pkt[:seUDPIVSizeV2]
		ct := pkt[seUDPIVSizeV2:]
		dec, err := c.aeadDec.Open(nil, iv, ct, nil)
		if err != nil {
			return nil, false, 0, 0, false
		}
		plain = dec
	} else {
		if len(pkt) < seUDPIVSizeV1+seUDPHeaderSize+seUDPIVSizeV1 {
			return nil, false, 0, 0, false
		}
		iv := pkt[:seUDPIVSizeV1]
		body := pkt[seUDPIVSizeV1:]
		key := seUDPCalcKeyV1(c.yourKeyV1[:], iv)
		rc, err := rc4.NewCipher(key[:])
		if err != nil {
			return nil, false, 0, 0, false
		}
		plain = make([]byte, len(body))
		rc.XORKeyStream(plain, body)
		// Verify trailing 20 zero bytes (UdpAccel.c lines 732-744).
		trailer := plain[len(plain)-seUDPIVSizeV1:]
		var acc byte
		for _, b := range trailer {
			acc |= b
		}
		if acc != 0 {
			return nil, false, 0, 0, false
		}
		plain = plain[:len(plain)-seUDPIVSizeV1]
	}

	if len(plain) < seUDPHeaderSize {
		return nil, false, 0, 0, false
	}
	cookie := binary.BigEndian.Uint32(plain[0:4])
	if cookie != c.myCookie {
		return nil, false, 0, 0, false
	}
	peerTick := binary.BigEndian.Uint64(plain[4:12])
	echoedMyTick := binary.BigEndian.Uint64(plain[12:20])
	innerSize := int(binary.BigEndian.Uint16(plain[20:22]))
	compFlag := plain[22] != 0
	if len(plain)-seUDPHeaderSize < innerSize {
		return nil, false, 0, 0, false
	}
	if innerSize == 0 {
		return nil, false, peerTick, echoedMyTick, true
	}
	data := plain[seUDPHeaderSize : seUDPHeaderSize+innerSize]
	if compFlag {
		zr, err := zlib.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, false, 0, 0, false
		}
		decomp, rerr := io.ReadAll(io.LimitReader(zr, seMaxEthFrame+64))
		_ = zr.Close()
		if rerr != nil {
			return nil, false, 0, 0, false
		}
		return decomp, true, peerTick, echoedMyTick, true
	}
	// plain is freshly allocated inside aeadDec.Open / make([]byte, len(body)), so slicing data directly
	// avoids a redundant second heap allocation + copy while keeping returned ownership exclusive.
	return data, false, peerTick, echoedMyTick, true
}

// seUDPAccel manages the live encrypted UDP fast-path attached to a softEtherTransport.
// If UDP packets stop arriving for the keepalive timeout, IsReady() atomically flips false
// and softEtherTransport seamlessly keeps forwarding over its TLS se×4 TCP sockets.
type seUDPAccel struct {
	conn        *net.UDPConn
	batchWriter *seUDPBatchWriter
	codec       *seUDPAccelCodec
	fastDetect  bool
	startedAt   time.Time

	txPaceMu   sync.Mutex
	paceTokens float64
	paceLast   time.Time

	peerMu      sync.RWMutex
	peerAddr    *net.UDPAddr
	altAddrs    []*net.UDPAddr
	lastSetTick uint64

	lastPeerTick   atomic.Uint64
	lastEchoMyTick atomic.Uint64
	lastRxTickMs   atomic.Uint64
	lastTxTickMs   atomic.Uint64
	firstStableMs  atomic.Uint64
	localMaxPkt    atomic.Int32
	txSeq          atomic.Uint64
	ready          atomic.Bool
	powerIdle      atomic.Bool
	countedActive  atomic.Bool
	countedVer     atomic.Bool
	closed         atomic.Bool
	closeOnce      sync.Once
	doneCh         chan struct{}
	kaWakeCh       chan struct{}
}

func parseSEPackIPv4(welcome map[string]packElem, name string) (netip.Addr, bool) {
	el, ok := welcome[name]
	if !ok || el.i32 == 0 {
		return netip.Addr{}, false
	}
	// SoftEther IPToUINT stores IPv4 octets in host little-endian layout (PackAddIpEx2 swaps on BE).
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], el.i32)
	a := netip.AddrFrom4(b)
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return netip.Addr{}, false
	}
	return a, true
}

func startSEUDPAccelFromWelcome(keys *seUDPAccelKeys, welcome map[string]packElem, remoteIP netip.Addr, onEthFrame func([]byte)) *seUDPAccel {
	if keys == nil || keys.conn == nil || welcome == nil {
		return nil
	}
	useEl, ok := welcome["use_udp_acceleration"]
	if !ok || useEl.i32 == 0 {
		return nil
	}
	// Never downgrade security: require encrypted UDP acceleration (reject plaintext mode).
	if encEl, hasEnc := welcome["udp_acceleration_use_encryption"]; hasEnc && encEl.i32 == 0 {
		return nil
	}
	portEl, hasPort := welcome["udp_acceleration_server_port"]
	if !hasPort || portEl.i32 == 0 || portEl.i32 > 65535 {
		return nil
	}
	srvPort := int(portEl.i32)
	srvCookie := welcome["udp_acceleration_server_cookie"].i32
	cliCookie := welcome["udp_acceleration_client_cookie"].i32
	if srvCookie == 0 || cliCookie == 0 {
		return nil
	}
	ver := 1
	if vEl, hasV := welcome["udp_acceleration_version"]; hasV && vEl.i32 == 2 {
		ver = 2
	}
	var myKey, srvKey []byte
	if ver == 2 {
		myKey = keys.keyV2[:]
		srvKey = welcome["udp_acceleration_server_key_v2"].data
		if len(srvKey) < chacha20poly1305.KeySize {
			// Fall back to v1 only if server supplied a valid v1 key.
			if k1 := welcome["udp_acceleration_server_key"].data; len(k1) >= seUDPKeySizeV1 {
				ver = 1
				myKey = keys.keyV1[:]
				srvKey = k1
			} else {
				return nil
			}
		}
	} else {
		myKey = keys.keyV1[:]
		srvKey = welcome["udp_acceleration_server_key"].data
	}
	if ver == 1 && welcome["use_hmac_on_udp_acceleration"].i32 != 0 {
		// We advertised support_hmac_on_udp_acceleration=0; reject unexpected v1 HMAC mode cleanly.
		return nil
	}
	codec, err := newSEUDPAccelCodec(ver, cliCookie, srvCookie, myKey, srvKey)
	if err != nil {
		return nil
	}

	primaryAddr := &net.UDPAddr{IP: net.IP(remoteIP.AsSlice()), Port: srvPort}
	var alts []*net.UDPAddr
	if repIP, ok := parseSEPackIPv4(welcome, "udp_acceleration_server_ip"); ok && repIP != remoteIP && !repIP.IsPrivate() {
		alts = append(alts, &net.UDPAddr{IP: net.IP(repIP.AsSlice()), Port: srvPort})
	}
	fastDetect := welcome["udp_accel_fast_disconnect_detect"].i32 != 0

	// Transfer ownership of keys.conn to u.
	u := &seUDPAccel{
		conn:        keys.conn,
		batchWriter: newSEUDPBatchWriter(keys.conn),
		codec:       codec,
		fastDetect:  fastDetect,
		startedAt:   time.Now(),
		paceTokens:  16384,
		paceLast:    time.Now(),
		peerAddr:    primaryAddr,
		altAddrs:    alts,
		doneCh:      make(chan struct{}),
		kaWakeCh:    make(chan struct{}, 1),
	}
	u.localMaxPkt.Store(int32(SoftEtherUDPMaxPacketSize()))
	keys.conn = nil
	seUDPStatsNegotiated.Add(1)

	go u.readLoop(onEthFrame)
	go u.keepaliveLoop()
	return u
}

func (u *seUDPAccel) tickMs() uint64 {
	ms := uint64(time.Since(u.startedAt).Milliseconds())
	if ms == 0 {
		return 1
	}
	return ms
}

func (u *seUDPAccel) timeoutMs() uint64 {
	if u.fastDetect {
		if flagSEUDPCellular.Load() {
			return 3600 // Extra jitter margin for LTE tower handoffs / 400ms cellular RTT spikes
		}
		return 2800 // Slightly above SoftEther's 2100ms fast detect to absorb Wi-Fi jitter
	}
	return 8500
}

func (u *seUDPAccel) updateReady(nowMs uint64) bool {
	if u == nil || u.closed.Load() {
		return false
	}
	lastRx := u.lastRxTickMs.Load()
	if lastRx == 0 || nowMs > lastRx+u.timeoutMs() {
		u.firstStableMs.Store(0)
		u.ready.Store(false)
		if u.countedActive.Swap(false) {
			seUDPStatsActiveNow.Add(-1)
		}
		return false
	}
	first := u.firstStableMs.Load()
	if first > 0 && nowMs >= first+seUDPStableDelayMs {
		u.ready.Store(true)
		if !u.countedActive.Swap(true) {
			seUDPStatsActiveNow.Add(1)
		}
		if !u.countedVer.Swap(true) {
			if u.codec.version == 2 {
				seUDPStatsV2Ready.Add(1)
			} else {
				seUDPStatsV1Ready.Add(1)
			}
		}
		return true
	}
	return false
}

func (u *seUDPAccel) IsReady() bool {
	if u == nil || !u.ready.Load() || u.closed.Load() {
		return false
	}
	return u.updateReady(u.tickMs())
}

func (u *seUDPAccel) effectiveMaxPacketSize() int {
	g := SoftEtherUDPMaxPacketSize()
	if u == nil {
		return g
	}
	l := int(u.localMaxPkt.Load())
	if l >= seUDPMinPacketSize && l < g {
		return l
	}
	return g
}

func (u *seUDPAccel) maxFrameSize() int {
	if u == nil || u.codec == nil {
		return 0
	}
	maxPkt := u.effectiveMaxPacketSize()
	if u.codec.version == 2 {
		return maxPkt - seUDPOverheadV2 - 1 // 1408 on Wi-Fi (1460), 1288 on LTE (1340)
	}
	return maxPkt - seUDPOverheadV1 - 1 // 1396 on Wi-Fi (1460), 1276 on LTE (1340)
}

func isUDPMsgSizeErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EMSGSIZE) {
		return true
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "message too long") || strings.Contains(low, "emsgsize")
}

func (u *seUDPAccel) stepDownMTU() {
	for {
		cur := u.localMaxPkt.Load()
		if cur <= seUDPMinPacketSize {
			return
		}
		next := cur - 64
		if next < seUDPMinPacketSize {
			next = seUDPMinPacketSize
		}
		if u.localMaxPkt.CompareAndSwap(cur, next) {
			return
		}
	}
}

func (u *seUDPAccel) nextPadBounds() (minPad, maxPad int) {
	if !IsChameleonBypassEnabled() {
		return 0, seUDPMaxPadSize
	}
	seq := u.txSeq.Add(1)
	if seq <= seUDPChameleonInitPktWindow {
		return seUDPChameleonInitMinPad, seUDPChameleonInitMaxPad
	}
	return 0, seUDPChameleonSteadyMaxPad
}

// sendCPSPrimeBurst (Track A3) emits 2-3 benign STUN/DTLS decoy datagrams on the exact same UDP
// 5-tuple before the first encrypted SoftEther UDP-Accel keepalive. Verified against upstream
// SoftEtherVPN UdpAccel.c lines 582-792: invalid datagrams silently return NULL with zero ban/state change.
func (u *seUDPAccel) sendCPSPrimeBurst() {
	if u == nil || u.closed.Load() || !IsChameleonBypassEnabled() {
		return
	}
	u.peerMu.RLock()
	dst := u.peerAddr
	u.peerMu.RUnlock()
	if dst == nil {
		return
	}
	blobs := [][]byte{
		BuildFakeSTUNBinding(),
		BuildFakeDTLSClientHello(),
	}
	if !flagSEUDPCellular.Load() {
		blobs = append(blobs, BuildFakeSTUNBinding())
	}
	sentAny := false
	for i, b := range blobs {
		if u.closed.Load() {
			return
		}
		if _, err := u.conn.WriteToUDP(b, dst); err == nil {
			sentAny = true
		}
		if i+1 < len(blobs) {
			wait := time.Duration(8+i*2) * time.Millisecond
			tm := time.NewTimer(wait)
			select {
			case <-u.doneCh:
				tm.Stop()
				return
			case <-tm.C:
			}
		}
	}
	if sentAny {
		chameleonUDPPrimeBursts.Add(1)
	}
}

func (u *seUDPAccel) SetPowerIdle(idle bool) {
	if u == nil {
		return
	}
	prev := u.powerIdle.Swap(idle)
	if prev && !idle && u.kaWakeCh != nil {
		select {
		case u.kaWakeCh <- struct{}{}:
		default:
		}
	}
}

func (u *seUDPAccel) nextKeepaliveInterval(nowMs uint64) time.Duration {
	if !u.ready.Load() || nowMs < 5_000 {
		if !u.fastDetect {
			return 1200 * time.Millisecond
		}
		return 650 * time.Millisecond
	}
	if u.powerIdle.Load() || flagSEUDPPowerIdle.Load() {
		// Pause UDP-Accel empty keepalives while screen is OFF (0 off-epoch LTE radio wakeups);
		// underlying SoftEther TCP channels remain alive on their aligned 18s epoch and UDP resumes on wake.
		return 0
	}
	return 3500 * time.Millisecond
}

func (u *seUDPAccel) paceCellularTX(pktBytes int) {
	if !flagSEUDPCellular.Load() || pktBytes <= 0 {
		return
	}
	const maxBurst = 16384.0
	const refillPerNs = 8.0 / 1000.0 // ~8 KB/ms (~64 Mbps ceiling): shapes micro-bursts for LTE modem queue without bottlenecking link
	u.txPaceMu.Lock()
	now := time.Now()
	if !u.paceLast.IsZero() {
		u.paceTokens += float64(now.Sub(u.paceLast).Nanoseconds()) * refillPerNs
		if u.paceTokens > maxBurst {
			u.paceTokens = maxBurst
		}
	}
	u.paceLast = now
	u.paceTokens -= float64(pktBytes)
	deficit := -u.paceTokens
	u.txPaceMu.Unlock()
	if deficit > 0 {
		waitDur := time.Duration(deficit / refillPerNs)
		if waitDur > 2*time.Millisecond {
			waitDur = 2 * time.Millisecond
		}
		if waitDur >= 150*time.Microsecond {
			time.Sleep(waitDur)
		}
	}
}

func (u *seUDPAccel) SendEth(eth []byte) bool {
	if !u.IsReady() || len(eth) == 0 || len(eth) > u.maxFrameSize() {
		return false
	}
	u.paceCellularTX(len(eth) + 48)
	nowMs := u.tickMs()
	minPad, maxPad := u.nextPadBounds()
	sc := seUDPBufPool.Get().(*seUDPScratch)
	pkt, err := u.codec.sealWithPadBoundsInto(sc, eth, 0, nowMs, u.lastPeerTick.Load(), u.effectiveMaxPacketSize(), minPad, maxPad)
	if err != nil {
		seUDPBufPool.Put(sc)
		return false
	}
	u.peerMu.RLock()
	dst := u.peerAddr
	u.peerMu.RUnlock()
	if dst == nil {
		seUDPBufPool.Put(sc)
		return false
	}
	_, werr := u.conn.WriteToUDP(pkt, dst)
	seUDPBufPool.Put(sc)
	if werr != nil {
		if isUDPMsgSizeErr(werr) {
			u.stepDownMTU()
		}
		return false
	}
	u.lastTxTickMs.Store(nowMs)
	seUDPStatsTxPkts.Add(1)
	return true
}

// SendEthBatch encrypts and transmits a burst of Ethernet frames in a single batched sendmmsg syscall.
func (u *seUDPAccel) SendEthBatch(frames [][]byte) int {
	if !u.IsReady() || len(frames) == 0 {
		return 0
	}
	u.peerMu.RLock()
	dst := u.peerAddr
	u.peerMu.RUnlock()
	if dst == nil {
		return 0
	}
	nowMs := u.tickMs()
	peerTick := u.lastPeerTick.Load()
	maxPkt := u.effectiveMaxPacketSize()
	maxFrame := u.maxFrameSize()
	scList := make([]*seUDPScratch, 0, len(frames))
	pkts := make([][]byte, 0, len(frames))
	for _, eth := range frames {
		if len(eth) == 0 || len(eth) > maxFrame {
			continue
		}
		minPad, maxPad := u.nextPadBounds()
		sc := seUDPBufPool.Get().(*seUDPScratch)
		pkt, err := u.codec.sealWithPadBoundsInto(sc, eth, 0, nowMs, peerTick, maxPkt, minPad, maxPad)
		if err != nil {
			seUDPBufPool.Put(sc)
			continue
		}
		scList = append(scList, sc)
		pkts = append(pkts, pkt)
	}
	var sent int
	if u.batchWriter != nil {
		sent = u.batchWriter.writeBatch(pkts, dst)
	} else {
		for _, pkt := range pkts {
			if _, werr := u.conn.WriteToUDP(pkt, dst); werr == nil {
				sent++
			}
		}
	}
	for _, sc := range scList {
		seUDPBufPool.Put(sc)
	}
	if sent > 0 {
		u.lastTxTickMs.Store(nowMs)
		seUDPStatsTxPkts.Add(uint64(sent))
	}
	return sent
}

func (u *seUDPAccel) sendKeepalive() {
	if u.closed.Load() {
		return
	}
	nowMs := u.tickMs()
	minPad, maxPad := u.nextPadBounds()
	sc := seUDPBufPool.Get().(*seUDPScratch)
	pkt, err := u.codec.sealWithPadBoundsInto(sc, nil, 0, nowMs, u.lastPeerTick.Load(), 1000, minPad, maxPad)
	if err != nil {
		seUDPBufPool.Put(sc)
		return
	}
	u.peerMu.RLock()
	dst := u.peerAddr
	alts := u.altAddrs
	u.peerMu.RUnlock()
	if dst != nil {
		_, _ = u.conn.WriteToUDP(pkt, dst)
	}
	if !u.ready.Load() {
		for _, alt := range alts {
			_, _ = u.conn.WriteToUDP(pkt, alt)
		}
	}
	seUDPBufPool.Put(sc)
}

func (u *seUDPAccel) keepaliveLoop() {
	// Track A3: prime the UDP 5-tuple with benign STUN/DTLS datagrams before the first encrypted keepalive.
	u.sendCPSPrimeBurst()
	// Kick off initial NAT-T hole-punch burst immediately.
	u.sendKeepalive()
	nextInt := u.nextKeepaliveInterval(u.tickMs())
	if nextInt <= 0 {
		nextInt = time.Hour
	}
	tm := time.NewTimer(nextInt)
	defer tm.Stop()
	for {
		if (u.powerIdle.Load() || flagSEUDPPowerIdle.Load()) && u.ready.Load() && u.tickMs() >= 5_000 {
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			select {
			case <-u.doneCh:
				return
			case <-u.kaWakeCh:
				nowMs := u.tickMs()
				u.updateReady(nowMs)
				u.sendKeepalive()
				ni := u.nextKeepaliveInterval(nowMs)
				if ni <= 0 {
					ni = time.Hour
				}
				tm.Reset(ni)
				continue
			}
		}
		select {
		case <-u.doneCh:
			return
		case <-u.kaWakeCh:
			if !tm.Stop() {
				select {
				case <-tm.C:
				default:
				}
			}
			nowMs := u.tickMs()
			u.updateReady(nowMs)
			u.sendKeepalive()
			ni := u.nextKeepaliveInterval(nowMs)
			if ni <= 0 {
				ni = time.Hour
			}
			tm.Reset(ni)
		case <-tm.C:
			nowMs := u.tickMs()
			u.updateReady(nowMs)
			if u.powerIdle.Load() || flagSEUDPPowerIdle.Load() {
				continue
			}
			lastTx := u.lastTxTickMs.Load()
			// Skip redundant empty keepalive when real UDP data was sent within the last 2s.
			if !u.ready.Load() || nowMs < 5_000 || lastTx == 0 || nowMs-lastTx >= 2_000 {
				u.sendKeepalive()
			}
			ni := u.nextKeepaliveInterval(nowMs)
			if ni <= 0 {
				ni = time.Hour
			}
			tm.Reset(ni)
		}
	}
}

func (u *seUDPAccel) readLoop(onEthFrame func([]byte)) {
	reader := newSEUDPBatchReader(u.conn)
	handleDatagram := func(pkt []byte, src *net.UDPAddr) {
		eth, _, peerTick, echoedMyTick, ok := u.codec.Open(pkt)
		if !ok {
			return
		}
		prevPeer := u.lastPeerTick.Load()
		if peerTick < prevPeer && prevPeer-peerTick >= seUDPWindowMs {
			// Drop stale/replayed datagram outside SoftEther's 30s sliding window.
			return
		}
		if peerTick > prevPeer {
			u.lastPeerTick.Store(peerTick)
			u.peerMu.RLock()
			sameAddr := u.peerAddr != nil && u.peerAddr.Port == src.Port && u.peerAddr.IP.Equal(src.IP)
			u.peerMu.RUnlock()
			if !sameAddr {
				u.peerMu.Lock()
				if peerTick > u.lastSetTick {
					u.lastSetTick = peerTick
					u.peerAddr = &net.UDPAddr{IP: append(net.IP(nil), src.IP...), Port: src.Port}
				}
				u.peerMu.Unlock()
			}
		}
		if echoedMyTick > u.lastEchoMyTick.Load() {
			u.lastEchoMyTick.Store(echoedMyTick)
		}
		nowMs := u.tickMs()
		if echoedMyTick != 0 && echoedMyTick+seUDPWindowMs >= nowMs {
			u.lastRxTickMs.Store(nowMs)
			u.firstStableMs.CompareAndSwap(0, nowMs)
			u.updateReady(nowMs)
		}
		seUDPStatsRxPkts.Add(1)
		if len(eth) > 0 && onEthFrame != nil {
			onEthFrame(eth)
		}
	}
	for {
		if u.closed.Load() {
			return
		}
		if err := reader.readBatch(handleDatagram); err != nil {
			if u.closed.Load() {
				return
			}
			continue
		}
	}
}

func (u *seUDPAccel) Close() {
	if u == nil {
		return
	}
	u.closeOnce.Do(func() {
		u.closed.Store(true)
		u.ready.Store(false)
		if u.countedActive.Swap(false) {
			seUDPStatsActiveNow.Add(-1)
		}
		close(u.doneCh)
		if u.conn != nil {
			_ = u.conn.Close()
		}
	})
}
