package ovpn

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	utls "github.com/refraction-networking/utls"
	"resigate/core/third_party/minivpn/pkg/tunnel"
)

//go:embed se_watermark.bin
var seWatermark []byte

const (
	seKeepAliveMagic = uint32(0xFFFFFFFF)
	seMaxEthFrame    = 1522
	seMaxBlocks      = 1024
	seMaxBlockBytes  = 10 * 1024 * 1024

	// Track A1: short-frame micro-batching threshold & coalesce ceiling (0 ms on bulk >= 520 B).
	seChameleonCoalesceMaxBytes = 520
	seChameleonCoalesceWindow   = 1000 * time.Microsecond

	// Track A2: reactive TSPU 16 KiB / ~25-packet stall detection & preemptive sub-16KB rotation thresholds.
	se16KBWindowMinBytes    = 10 * 1024
	se16KBWindowMaxBytes    = 48 * 1024
	se16KBProvenCleanBytes  = 64 * 1024 // Any single TCP socket pushing >=64 KiB proves route has no 16 KiB cap
	se16KBMinPkts           = 14
	se16KBWatchdogStall     = 3500 * time.Millisecond
	se16KBSingleChanDead    = 11500 * time.Millisecond // Strictly > SoftEther server 5-10s keepalive interval
	seCarouselMaxBytes      = 12 * 1024
	seCarouselMaxPkts       = 18
	seCarouselDrainGrace    = 250 * time.Millisecond
	seCarouselMinSpawnGap   = 150 * time.Millisecond

	sePowerIdleKeepalive = 18 * time.Second
)

var (
	flagSEPowerIdle atomic.Bool

	seBatchBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 0, 16*1024)
			return &b
		},
	}
	seEthScratchPool = sync.Pool{
		New: func() any {
			var b [seMaxEthFrame]byte
			return &b
		},
	}
)

// SetSoftEtherPowerIdle switches SoftEther transport keepalives into low-power synchronized mode.
func SetSoftEtherPowerIdle(idle bool) {
	flagSEPowerIdle.Store(idle)
	SetSoftEtherUDPAccelPowerIdle(idle)
}

func seAlignedKeepaliveInterval(interval time.Duration) time.Duration {
	if interval <= 0 {
		interval = sePowerIdleKeepalive
	}
	// Align multi-channel keepalives to shared epoch slots so 32 TCP channels coalesce radio wakeups.
	now := time.Now()
	next := now.Truncate(interval).Add(interval)
	d := next.Sub(now)
	if d < 500*time.Millisecond {
		d += interval
	}
	return d
}

var seFakeSNIs = []string{
	"www.microsoft.com",
	"ajax.googleapis.com",
	"cdn.jsdelivr.net",
	"login.microsoftonline.com",
	"dl.google.com",
	"fonts.gstatic.com",
	"download.windowsupdate.com",
	"api.github.com",
	"ocsp.digicert.com",
	"crl.globalsign.com",
	"time.apple.com",
	"connectivitycheck.gstatic.com",
	"msftconnecttest.com",
	"storage.googleapis.com",
	"update.googleapis.com",
	"assets.msn.com",
}

var seALPNProfiles = [][]string{
	{"h2", "http/1.1"},
	{"http/1.1"},
	{"http/1.1", "h2"},
}

func pickSoftEtherSNI(ip netip.Addr, port int) string {
	if IsTransportMaskingEnabled() {
		var r [1]byte
		if _, err := rand.Read(r[:]); err == nil {
			return seFakeSNIs[int(r[0])%len(seFakeSNIs)]
		}
	}
	b := ip.As4()
	idx := (int(b[0]) + int(b[1])*3 + int(b[2])*7 + int(b[3])*11 + port) % 4
	if idx < 0 {
		idx = -idx
	}
	return seFakeSNIs[idx]
}

func pickSoftEtherALPN() []string {
	if !IsTransportMaskingEnabled() {
		return nil
	}
	var r [1]byte
	_, _ = rand.Read(r[:])
	return seALPNProfiles[int(r[0])%len(seALPNProfiles)]
}

// ---- SoftEther binary Pack wire codec (SoftEtherVPN_Stable Pack.c, Apache-2.0) ----

type packValKind uint8

const (
	packInt    packValKind = 0 // VALUE_INT
	packData   packValKind = 1 // VALUE_DATA
	packStr    packValKind = 2 // VALUE_STR
	packUniStr packValKind = 3 // VALUE_UNISTR
	packInt64  packValKind = 4 // VALUE_INT64
)

type packElem struct {
	name string
	kind packValKind
	i32  uint32
	i64  uint64
	str  string
	data []byte
}

func writePackBufStr(buf *bytes.Buffer, s string) {
	// SoftEther WriteBufStr writes len(s)+1 (including NUL count), then raw len(s) bytes without NUL!
	_ = binary.Write(buf, binary.BigEndian, uint32(len(s)+1))
	buf.WriteString(s)
}

func packEncode(elems []packElem) []byte {
	var buf bytes.Buffer
	buf.Grow(512)
	_ = binary.Write(&buf, binary.BigEndian, uint32(len(elems)))
	for _, e := range elems {
		writePackBufStr(&buf, e.name)
		_ = binary.Write(&buf, binary.BigEndian, uint32(e.kind))
		_ = binary.Write(&buf, binary.BigEndian, uint32(1)) // num_value = 1
		switch e.kind {
		case packInt:
			_ = binary.Write(&buf, binary.BigEndian, e.i32)
		case packInt64:
			_ = binary.Write(&buf, binary.BigEndian, e.i64)
		case packData:
			_ = binary.Write(&buf, binary.BigEndian, uint32(len(e.data)))
			buf.Write(e.data)
		case packStr:
			_ = binary.Write(&buf, binary.BigEndian, uint32(len(e.str)))
			buf.WriteString(e.str)
		case packUniStr:
			b := []byte(e.str)
			_ = binary.Write(&buf, binary.BigEndian, uint32(len(b)+1))
			buf.Write(b)
			buf.WriteByte(0)
		}
	}
	return buf.Bytes()
}

func packDecode(raw []byte) (map[string]packElem, error) {
	if len(raw) < 4 {
		return nil, errors.New("se pack: truncated header")
	}
	r := bytes.NewReader(raw)
	var numElem uint32
	if err := binary.Read(r, binary.BigEndian, &numElem); err != nil {
		return nil, err
	}
	if numElem > 512 {
		return nil, fmt.Errorf("se pack: too many elements (%d)", numElem)
	}
	out := make(map[string]packElem, int(numElem))
	for i := uint32(0); i < numElem; i++ {
		var nameLenPlus1 uint32
		if err := binary.Read(r, binary.BigEndian, &nameLenPlus1); err != nil {
			return nil, err
		}
		if nameLenPlus1 == 0 || nameLenPlus1 > 256 {
			return nil, errors.New("se pack: bad name length")
		}
		nb := make([]byte, nameLenPlus1-1)
		if _, err := io.ReadFull(r, nb); err != nil {
			return nil, err
		}
		var kindU, numVal uint32
		if err := binary.Read(r, binary.BigEndian, &kindU); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.BigEndian, &numVal); err != nil {
			return nil, err
		}
		if numVal > 128 {
			return nil, errors.New("se pack: too many values")
		}
		name := string(nb)
		for v := uint32(0); v < numVal; v++ {
			var el packElem
			el.name = name
			el.kind = packValKind(kindU)
			switch packValKind(kindU) {
			case packInt:
				if err := binary.Read(r, binary.BigEndian, &el.i32); err != nil {
					return nil, err
				}
			case packInt64:
				if err := binary.Read(r, binary.BigEndian, &el.i64); err != nil {
					return nil, err
				}
			case packData, packStr, packUniStr:
				var sz uint32
				if err := binary.Read(r, binary.BigEndian, &sz); err != nil {
					return nil, err
				}
				if sz > 1024*1024 {
					return nil, errors.New("se pack: value too large")
				}
				b := make([]byte, sz)
				if _, err := io.ReadFull(r, b); err != nil {
					return nil, err
				}
				if el.kind == packData {
					el.data = b
				} else {
					el.str = strings.TrimRight(string(b), "\x00")
				}
			default:
				return nil, fmt.Errorf("se pack: unknown value kind %d", kindU)
			}
			if v == 0 {
				out[strings.ToLower(name)] = el
			}
		}
	}
	return out, nil
}

func buildSEWatermarkBody() []byte {
	var r [1]byte
	_, _ = rand.Read(r[:])
	pad := 16 + int(r[0]%96)
	out := make([]byte, len(seWatermark)+pad)
	copy(out, seWatermark)
	_, _ = rand.Read(out[len(seWatermark):])
	return out
}

const sePadAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// buildAnyTLSPaddingHeaders adds browser-like HTTP/1.1 headers plus variable-length padding
// (24..192 ASCII bytes, strictly inside SoftEther's HTTP_VALUE_MAX_LEN=1024) so the first
// post-handshake TLS records (/vpnsvc/connect.cgi and /vpnsvc/vpn.cgi) never have a fixed size.
func buildAnyTLSPaddingHeaders() string {
	var lenB [1]byte
	_, _ = rand.Read(lenB[:])
	padLen := 24 + int(lenB[0]%169) // 24..192 bytes
	raw := make([]byte, padLen)
	_, _ = rand.Read(raw)
	for i := range raw {
		raw[i] = sePadAlphabet[int(raw[i])%len(sePadAlphabet)]
	}
	return "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36\r\n" +
		"Accept: */*\r\n" +
		"Accept-Language: en-US,en;q=0.9\r\n" +
		"X-Client-Data: " + string(raw) + "\r\n"
}

// sendSEInitialPaddingKeepalive emits one RFC-legal SoftEther keepalive block of random length
// (48..240 bytes) immediately before streaming data starts, masking TLS-in-TLS burst signatures.
func sendSEInitialPaddingKeepalive(w io.Writer) error {
	var r [1]byte
	_, _ = rand.Read(r[:])
	sz := 48 + int(r[0]%193)
	pkt := make([]byte, 8+sz)
	binary.BigEndian.PutUint32(pkt[0:4], seKeepAliveMagic)
	binary.BigEndian.PutUint32(pkt[4:8], uint32(sz))
	_, _ = rand.Read(pkt[8:])
	_, err := w.Write(pkt)
	return err
}

func sendSEHTTPPost(w io.Writer, host, path, contentType string, body []byte) error {
	extra := ""
	if IsTransportMaskingEnabled() {
		extra = buildAnyTLSPaddingHeaders()
	}
	hdr := fmt.Sprintf(
		"POST %s HTTP/1.1\r\nHost: %s\r\n%sContent-Type: %s\r\nContent-Length: %d\r\nConnection: Keep-Alive\r\n\r\n",
		path, host, extra, contentType, len(body),
	)
	buf := make([]byte, len(hdr)+len(body))
	copy(buf, hdr)
	copy(buf[len(hdr):], body)
	_, err := w.Write(buf)
	return err
}

func recvSEHTTPPack(br *bufio.Reader) (int, map[string]packElem, error) {
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, nil, nil
	}
	pk, err := packDecode(body)
	return resp.StatusCode, pk, err
}

// ---- Ethernet / ARP / DHCP helpers ----

func ipv4HdrChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildDHCPFrame(mac [6]byte, xid uint32, msgType byte, reqIP, srvIP [4]byte) []byte {
	var opts bytes.Buffer
	opts.Write([]byte{53, 1, msgType})
	opts.Write([]byte{61, 7, 1})
	opts.Write(mac[:])
	if msgType == 3 { // REQUEST
		opts.Write([]byte{50, 4})
		opts.Write(reqIP[:])
		if srvIP != ([4]byte{}) {
			opts.Write([]byte{54, 4})
			opts.Write(srvIP[:])
		}
	}
	opts.Write([]byte{55, 3, 1, 3, 6}) // mask, router, dns
	opts.WriteByte(255)
	for opts.Len() < 60 {
		opts.WriteByte(0)
	}

	bootp := make([]byte, 240+opts.Len())
	bootp[0] = 1 // BOOTREQUEST
	bootp[1] = 1 // Ethernet
	bootp[2] = 6 // MAC len
	binary.BigEndian.PutUint32(bootp[4:8], xid)
	binary.BigEndian.PutUint16(bootp[10:12], 0x8000) // broadcast flag
	copy(bootp[28:34], mac[:])
	copy(bootp[236:240], []byte{99, 130, 83, 99}) // DHCP magic cookie
	copy(bootp[240:], opts.Bytes())

	udpLen := 8 + len(bootp)
	ipLen := 20 + udpLen
	frame := make([]byte, 14+ipLen)
	copy(frame[0:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF})
	copy(frame[6:12], mac[:])
	frame[12], frame[13] = 0x08, 0x00

	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[16:20], []byte{255, 255, 255, 255})
	binary.BigEndian.PutUint16(ip[10:12], ipv4HdrChecksum(ip[:20]))

	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], 68)
	binary.BigEndian.PutUint16(udp[2:4], 67)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	// UDP checksum 0 is valid for IPv4 DHCP
	copy(udp[8:], bootp)
	return frame
}

type seDHCPLease struct {
	ip       netip.Addr
	serverID [4]byte
	gwMAC    [6]byte
}

func parseDHCPReply(frame []byte, expectedXID uint32, expectedType byte) (seDHCPLease, bool) {
	if len(frame) < 14+20+8+240 || frame[12] != 0x08 || frame[13] != 0x00 {
		return seDHCPLease{}, false
	}
	ip := frame[14:]
	if ip[0]>>4 != 4 || ip[9] != 17 {
		return seDHCPLease{}, false
	}
	ihl := int(ip[0]&0x0F) * 4
	if ihl < 20 || len(ip) < ihl+8+240 {
		return seDHCPLease{}, false
	}
	udp := ip[ihl:]
	if binary.BigEndian.Uint16(udp[0:2]) != 67 || binary.BigEndian.Uint16(udp[2:4]) != 68 {
		return seDHCPLease{}, false
	}
	bootp := udp[8:]
	if binary.BigEndian.Uint32(bootp[4:8]) != expectedXID ||
		!bytes.Equal(bootp[236:240], []byte{99, 130, 83, 99}) {
		return seDHCPLease{}, false
	}
	var yi [4]byte
	copy(yi[:], bootp[16:20])
	if yi == ([4]byte{}) {
		return seDHCPLease{}, false
	}
	var lease seDHCPLease
	lease.ip = netip.AddrFrom4(yi)
	copy(lease.gwMAC[:], frame[6:12])

	var mtype byte
	opts := bootp[240:]
	for i := 0; i < len(opts); {
		code := opts[i]
		i++
		if code == 0 {
			continue
		}
		if code == 255 || i >= len(opts) {
			break
		}
		l := int(opts[i])
		i++
		if i+l > len(opts) {
			break
		}
		v := opts[i : i+l]
		i += l
		if code == 53 && l == 1 {
			mtype = v[0]
		} else if code == 54 && l == 4 {
			copy(lease.serverID[:], v)
		}
	}
	if expectedType != 0 && mtype != expectedType {
		return seDHCPLease{}, false
	}
	return lease, true
}

// MaybeBuildSEARPReply answers an Ethernet/IPv4 ARP Request targeting our leased virtual IP.
func MaybeBuildSEARPReply(frame []byte, myMAC [6]byte, myIP [4]byte) []byte {
	if len(frame) < 42 || frame[12] != 0x08 || frame[13] != 0x06 {
		return nil
	}
	arp := frame[14:42]
	if !bytes.Equal(arp[0:8], []byte{0, 1, 8, 0, 6, 4, 0, 1}) {
		return nil
	}
	if !bytes.Equal(arp[24:28], myIP[:]) {
		return nil
	}
	rep := make([]byte, 60)
	copy(rep[0:6], arp[8:14])
	copy(rep[6:12], myMAC[:])
	rep[12], rep[13] = 0x08, 0x06
	copy(rep[14:22], []byte{0, 1, 8, 0, 6, 4, 0, 2})
	copy(rep[22:28], myMAC[:])
	copy(rep[28:32], myIP[:])
	copy(rep[32:38], arp[8:14])
	copy(rep[38:42], arp[14:18])
	return rep
}

func sendSEEthBatch(w io.Writer, frames [][]byte) error {
	_, err := sendSEEthBatchCounted(w, frames)
	return err
}

func sendSEEthBatchCounted(w io.Writer, frames [][]byte) (int, error) {
	if len(frames) == 0 {
		return 0, nil
	}
	total := 4
	for _, f := range frames {
		total += 4 + len(f)
	}
	var buf []byte
	var pooled *[]byte
	if total <= 64*1024 {
		pooled = seBatchBufPool.Get().(*[]byte)
		if cap(*pooled) < total {
			*pooled = make([]byte, total)
		}
		buf = (*pooled)[:total]
	} else {
		buf = make([]byte, total)
	}
	binary.BigEndian.PutUint32(buf[0:4], uint32(len(frames)))
	off := 4
	for _, f := range frames {
		binary.BigEndian.PutUint32(buf[off:off+4], uint32(len(f)))
		off += 4
		copy(buf[off:off+len(f)], f)
		off += len(f)
	}
	n, err := w.Write(buf)
	if pooled != nil {
		seBatchBufPool.Put(pooled)
	}
	return n, err
}

func sendSEKeepalive(w io.Writer) error {
	r := byte(mrand.Uint32())
	sz := 16 + int(r%48)
	if IsTransportMaskingEnabled() {
		// Variable 24..279B keepalive padding obfuscates packet-size statistics against DPI.
		sz = 24 + int(r)
	}
	var stackBuf [8 + 280]byte
	buf := stackBuf[:8+sz]
	binary.BigEndian.PutUint32(buf[0:4], seKeepAliveMagic)
	binary.BigEndian.PutUint32(buf[4:8], uint32(sz))
	for off := 8; off+8 <= len(buf); off += 8 {
		binary.LittleEndian.PutUint64(buf[off:off+8], mrand.Uint64())
	}
	if rem := (len(buf) - 8) & 7; rem > 0 {
		v := mrand.Uint64()
		for i := 0; i < rem; i++ {
			buf[len(buf)-rem+i] = byte(v >> (8 * i))
		}
	}
	_, err := w.Write(buf)
	return err
}

func nextSEKeepaliveInterval() time.Duration {
	if flagSEPowerIdle.Load() {
		return seAlignedKeepaliveInterval(sePowerIdleKeepalive)
	}
	if !IsTransportMaskingEnabled() {
		return 8 * time.Second
	}
	// Randomized 5.5s..10.5s jitter breaks periodic keepalive cadence fingerprinting.
	return 5500*time.Millisecond + time.Duration(int(mrand.Uint32N(50))*100)*time.Millisecond
}

func recvSEEthBatch(r io.Reader) ([][]byte, error) {
	frames, _, err := recvSEEthBatchCounted(r)
	return frames, err
}

func recvSEEthBatchCounted(r io.Reader) ([][]byte, int, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, 0, err
	}
	wireBytes := 4
	nb := binary.BigEndian.Uint32(hdr[:])
	if nb == 0 {
		return nil, wireBytes, nil
	}
	if nb == seKeepAliveMagic {
		var klen [4]byte
		if _, err := io.ReadFull(r, klen[:]); err != nil {
			return nil, wireBytes, err
		}
		wireBytes += 4
		klenU := binary.BigEndian.Uint32(klen[:])
		if klenU > 65536 {
			return nil, wireBytes, errors.New("se: keepalive too large")
		}
		if klenU > 0 {
			n, err := io.CopyN(io.Discard, r, int64(klenU))
			wireBytes += int(n)
			if err != nil {
				return nil, wireBytes, err
			}
		}
		return nil, wireBytes, nil
	}
	if nb > seMaxBlocks {
		return nil, wireBytes, fmt.Errorf("se: block count overflow (%d)", nb)
	}
	capHint := int(nb)
	if capHint > 64 {
		capHint = 64
	}
	out := make([][]byte, 0, capHint)
	for i := uint32(0); i < nb; i++ {
		var flen [4]byte
		if _, err := io.ReadFull(r, flen[:]); err != nil {
			return nil, wireBytes, err
		}
		wireBytes += 4
		flenU := binary.BigEndian.Uint32(flen[:])
		if flenU > seMaxEthFrame*2 || flenU > seMaxBlockBytes {
			return nil, wireBytes, fmt.Errorf("se: frame too large (%d)", flenU)
		}
		fsz := int(flenU)
		fr := make([]byte, fsz)
		if fsz > 0 {
			n, err := io.ReadFull(r, fr)
			wireBytes += n
			if err != nil {
				return nil, wireBytes, err
			}
		}
		out = append(out, fr)
	}
	return out, wireBytes, nil
}

func ipv4FlowHash(ip []byte) int {
	if len(ip) < 20 || ip[0]>>4 != 4 {
		return 0
	}
	h := uint32(ip[9])*2654435761 ^
		binary.BigEndian.Uint32(ip[12:16]) ^
		binary.BigEndian.Uint32(ip[16:20])
	ihl := int(ip[0]&0x0F) * 4
	if (ip[9] == 6 || ip[9] == 17) && len(ip) >= ihl+4 {
		h ^= binary.BigEndian.Uint32(ip[ihl:ihl+4]) * 40503
	}
	h ^= h >> 16
	return int(h & 0x7FFFFFFF)
}

type seWriterSlot struct {
	id                  int
	conn                net.Conn
	tx                  chan []byte
	strat               string
	txBytes             atomic.Int64
	rxBytes             atomic.Int64
	txPkts              atomic.Int64
	rxPkts              atomic.Int64
	awaitingRxSinceNano atomic.Int64
	retiring            atomic.Bool
}

func estimateWireTCPSegments(wireBytes int) int64 {
	if wireBytes <= 0 {
		return 0
	}
	segs := (wireBytes + 1399) / 1400
	if segs < 1 {
		return 1
	}
	return int64(segs)
}

func (ws *seWriterSlot) isIn16KBDangerWindow() bool {
	if ws == nil {
		return false
	}
	totBytes := ws.txBytes.Load() + ws.rxBytes.Load()
	totPkts := ws.txPkts.Load() + ws.rxPkts.Load()
	if totBytes >= se16KBWindowMinBytes && totBytes <= se16KBWindowMaxBytes {
		return true
	}
	return totPkts >= se16KBMinPkts && totBytes <= se16KBWindowMaxBytes
}

func (ws *seWriterSlot) exceedsCarouselBudget() bool {
	if ws == nil {
		return false
	}
	return ws.txBytes.Load()+ws.rxBytes.Load() >= seCarouselMaxBytes ||
		ws.txPkts.Load()+ws.rxPkts.Load() >= seCarouselMaxPkts
}

type softEtherTransport struct {
	clientMAC   [6]byte
	gwMAC       [6]byte
	localIP     [4]byte
	endpoint    string
	rxCh        chan []byte
	lastRxNano  atomic.Int64
	activeConns atomic.Int32

	// Track A1: fixed 1 KiB lock-free inner TCP flow packet counter for handshake decorrelation.
	flowSeq [256]atomic.Uint32

	// Track A2: reactive Sub-16KB ephemeral TCP channel carousel state (inactive on clean routes).
	nextChanID            atomic.Int32
	serverMaxConn         int
	targetConns           int
	provenCleanPath       atomic.Bool
	carouselActive        atomic.Bool
	carouselDialFail      atomic.Int32
	carouselCooldownUntil atomic.Int64
	carouselLastSpawnNano atomic.Int64
	carouselSem           chan struct{}
	dialAddFn             func(ctx context.Context) (net.Conn, *bufio.Reader, string, error)
	baseCtx               context.Context
	baseCancel            context.CancelFunc

	wMu       sync.RWMutex
	writers   []*seWriterSlot
	udpAccel  *seUDPAccel
	closed    atomic.Bool
	closeOnce sync.Once
	doneCh    chan struct{}
}

// chameleonFlowOffset spreads the first 6 short inner TCP handshake frames (SYN, ACK, inner
// ClientHello, Finished) across parallel SoftEther TCP channels to break single-5-tuple TLS-in-TLS
// CSCSC correlation (Xue et al., USENIX 2024). Bulk packets (>6 or >=1300B) stay pinned to offset 0
// with a single atomic Load() (zero atomic writes, zero reordering).
func (s *softEtherTransport) chameleonFlowOffset(ipPkt []byte, flowHash int) int {
	if len(ipPkt) < 40 || ipPkt[0]>>4 != 4 || ipPkt[9] != 6 {
		return 0
	}
	ihl := int(ipPkt[0]&0x0F) * 4
	if ihl < 20 || len(ipPkt) < ihl+14 {
		return 0
	}
	flags := ipPkt[ihl+13]
	bucket := flowHash & 255
	var seq uint32
	switch {
	case flags&0x02 != 0: // TCP SYN
		s.flowSeq[bucket].Store(1)
		seq = 1
	case flags&(0x01|0x04) != 0: // TCP FIN or RST
		s.flowSeq[bucket].Store(0)
		return 0
	default:
		cur := s.flowSeq[bucket].Load()
		if cur == 0 || cur >= 8 {
			return 0
		}
		seq = s.flowSeq[bucket].Add(1)
	}
	if seq >= 1 && seq <= 6 && len(ipPkt) < 1300 {
		chameleonDecorrFrames.Add(1)
		return int(seq - 1)
	}
	return 0
}

func (s *softEtherTransport) pickWriterSlot(ipPkt []byte) *seWriterSlot {
	h := ipv4FlowHash(ipPkt)
	s.wMu.RLock()
	n := len(s.writers)
	if n == 0 {
		s.wMu.RUnlock()
		return nil
	}
	if n == 1 {
		ws := s.writers[0]
		s.wMu.RUnlock()
		return ws
	}
	off := 0
	if IsChameleonBypassEnabled() {
		off = s.chameleonFlowOffset(ipPkt, h)
	}
	startIdx := (h + off) % n
	ws := s.writers[startIdx]
	if ws.retiring.Load() {
		for step := 1; step < n; step++ {
			cand := s.writers[(startIdx+step)%n]
			if !cand.retiring.Load() {
				ws = cand
				break
			}
		}
	}
	s.wMu.RUnlock()
	return ws
}

func (s *softEtherTransport) find16KBStalledChannel(nowNano int64) *seWriterSlot {
	if s.provenCleanPath.Load() || s.UDPAccelReady() || !IsChameleonBypassEnabled() {
		return nil
	}
	// On SoftEther Multi-TCP (se×N), the server may send all S->C replies on ch[0] while the client
	// transmits ACKs/frames on ch[1..N]. Therefore check whole-tunnel RX liveness first!
	wholeTunnelStalled := nowNano-s.lastRxNano.Load() >= se16KBWatchdogStall.Nanoseconds()
	singleChanCutoff := se16KBSingleChanDead.Nanoseconds()
	s.wMu.RLock()
	defer s.wMu.RUnlock()
	for _, ws := range s.writers {
		if ws.retiring.Load() {
			continue
		}
		waitSince := ws.awaitingRxSinceNano.Load()
		if waitSince <= 0 || !ws.isIn16KBDangerWindow() {
			continue
		}
		waited := nowNano - waitSince
		if wholeTunnelStalled && waited >= se16KBWatchdogStall.Nanoseconds() {
			return ws
		}
		// Even if another channel is alive, a channel that previously carried >=10 KiB RX and went
		// totally silent past SoftEther's 5-10s server keepalive interval is genuinely blackholed.
		if ws.rxBytes.Load() >= se16KBWindowMinBytes && waited >= singleChanCutoff {
			return ws
		}
	}
	return nil
}

func (s *softEtherTransport) startCarouselWatchdog() {
	if s.serverMaxConn <= 1 || s.dialAddFn == nil || s.provenCleanPath.Load() {
		return
	}
	go func() {
		tk := time.NewTicker(1200 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-s.doneCh:
				return
			case <-tk.C:
				if s.provenCleanPath.Load() {
					return
				}
				if stalled := s.find16KBStalledChannel(time.Now().UnixNano()); stalled != nil {
					s.trigger16KBCarousel(stalled)
				}
			}
		}
	}()
}

func (s *softEtherTransport) trigger16KBCarousel(ws *seWriterSlot) {
	if s == nil || s.closed.Load() || !IsChameleonBypassEnabled() || s.provenCleanPath.Load() {
		return
	}
	chameleonCarouselStalls.Add(1)
	s.carouselActive.Store(true)
	if s.endpoint != "" {
		markSE16KBEndpoint(s.endpoint)
		if ws != nil && ws.strat != "" && ws.strat != DesyncStratPlain {
			GlobalSoftEtherCircular().RecordFailure(s.endpoint, ws.strat, "16kb_stall")
		}
	}
	if ws != nil {
		s.rotateChannelAsync(ws)
	}
}

func (s *softEtherTransport) maybeRotateChannel(ws *seWriterSlot) {
	if ws == nil || s.closed.Load() || s.UDPAccelReady() || !IsChameleonBypassEnabled() {
		return
	}
	if !s.provenCleanPath.Load() && ws.txBytes.Load()+ws.rxBytes.Load() >= se16KBProvenCleanBytes {
		if s.provenCleanPath.CompareAndSwap(false, true) && s.endpoint != "" {
			clearSE16KBEndpoint(s.endpoint)
		}
		s.carouselActive.Store(false)
		return
	}
	if s.provenCleanPath.Load() || !s.carouselActive.Load() {
		return
	}
	if s.serverMaxConn <= 1 || s.dialAddFn == nil || ws.retiring.Load() {
		return
	}
	if !ws.exceedsCarouselBudget() {
		return
	}
	s.rotateChannelAsync(ws)
}

func (s *softEtherTransport) rotateChannelAsync(ws *seWriterSlot) {
	if ws == nil || s.closed.Load() || s.serverMaxConn <= 1 || s.dialAddFn == nil || s.carouselSem == nil {
		return
	}
	nowNano := time.Now().UnixNano()
	if nowNano < s.carouselCooldownUntil.Load() {
		return
	}
	lastSpawn := s.carouselLastSpawnNano.Load()
	if lastSpawn > 0 && nowNano-lastSpawn < seCarouselMinSpawnGap.Nanoseconds() {
		return
	}
	select {
	case s.carouselSem <- struct{}{}:
	default:
		return
	}
	if !ws.retiring.CompareAndSwap(false, true) {
		<-s.carouselSem
		return
	}
	s.carouselLastSpawnNano.Store(nowNano)

	go func() {
		defer func() { <-s.carouselSem }()
		if s.closed.Load() {
			return
		}
		parentCtx := s.baseCtx
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		curActive := int(s.activeConns.Load())
		hasHeadroom := curActive < s.serverMaxConn
		closedFirst := false
		if !hasHeadroom {
			// Server max_connection cap reached: never self-kill the sole active socket.
			if curActive < 2 {
				ws.retiring.Store(false)
				return
			}
			_ = ws.conn.Close()
			closedFirst = true
			tm := time.NewTimer(25 * time.Millisecond)
			select {
			case <-s.doneCh:
				tm.Stop()
				return
			case <-tm.C:
			}
		}

		dCtx, cancel := context.WithTimeout(parentCtx, 3200*time.Millisecond)
		cNew, brNew, stratNew, err := s.dialAddFn(dCtx)
		cancel()
		if err != nil || cNew == nil || s.closed.Load() {
			if cNew != nil {
				_ = cNew.Close()
			}
			fails := s.carouselDialFail.Add(1)
			if fails >= 3 {
				s.carouselCooldownUntil.Store(time.Now().Add(3 * time.Second).UnixNano())
				s.carouselDialFail.Store(0)
			}
			if !closedFirst {
				ws.retiring.Store(false)
			}
			return
		}
		s.carouselDialFail.Store(0)
		newID := int(s.nextChanID.Add(1))
		s.addChannelWithStrat(newID, cNew, brNew, stratNew)
		chameleonCarouselRotOk.Add(1)

		if !closedFirst {
			// Make-before-break: keep old socket draining in-flight S->C frames briefly before closing.
			tm := time.NewTimer(seCarouselDrainGrace)
			select {
			case <-s.doneCh:
				tm.Stop()
			case <-tm.C:
			}
			_ = ws.conn.Close()
		}
	}()
}

func (s *softEtherTransport) SetPowerIdle(idle bool) {
	if s != nil && s.udpAccel != nil {
		s.udpAccel.SetPowerIdle(idle)
	}
}

func (s *softEtherTransport) UDPAccelReady() bool {
	return s != nil && s.udpAccel != nil && s.udpAccel.IsReady()
}

func (s *softEtherTransport) ReadPacket() ([]byte, error) {
	select {
	case pkt, ok := <-s.rxCh:
		if !ok {
			return nil, net.ErrClosed
		}
		return pkt, nil
	case <-s.doneCh:
		return nil, net.ErrClosed
	}
}

func isSmallCriticalIPv4Packet(ipPkt []byte) bool {
	if len(ipPkt) < 28 || len(ipPkt) > 384 || ipPkt[0]>>4 != 4 {
		return false
	}
	ihl := int(ipPkt[0]&0x0F) * 4
	if ihl < 20 || len(ipPkt) < ihl+8 {
		return false
	}
	switch ipPkt[9] {
	case 17: // UDP: DNS (:53) or small low-latency voice/game datagrams (<=256B, not HTTP/QUIC :80/:443)
		dstPort := uint16(ipPkt[ihl+2])<<8 | uint16(ipPkt[ihl+3])
		if dstPort == 53 {
			return true
		}
		return dstPort != 443 && dstPort != 80 && len(ipPkt) <= 256
	case 6: // TCP: bare SYN or initial TLS ClientHello on same session
		if len(ipPkt) < ihl+20 {
			return false
		}
		flags := ipPkt[ihl+13]
		if flags&0x12 == 0x02 { // SYN without ACK
			return true
		}
		doff := int(ipPkt[ihl+12]>>4) * 4
		if doff >= 20 && len(ipPkt) > ihl+doff+5 {
			pay := ipPkt[ihl+doff:]
			if pay[0] == 0x16 && pay[5] == 0x01 {
				return true
			}
		}
	}
	return false
}

func (s *softEtherTransport) Write(ipPkt []byte) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(ipPkt) < 20 || len(ipPkt) > seMaxEthFrame-14 {
		return len(ipPkt), nil
	}
	frameLen := 14 + len(ipPkt)

	// Prefer native SoftEther UDP Acceleration (ChaCha20-Poly1305 / v1) once bidirectional keepalives
	// are confirmed; use pooled scratch buffer here so UDP TX causes ZERO heap allocations!
	if s.udpAccel != nil && s.udpAccel.IsReady() && frameLen <= s.udpAccel.maxFrameSize() {
		sc := seEthScratchPool.Get().(*[seMaxEthFrame]byte)
		eth := sc[:frameLen]
		copy(eth[0:6], s.gwMAC[:])
		copy(eth[6:12], s.clientMAC[:])
		eth[12], eth[13] = 0x08, 0x00
		copy(eth[14:], ipPkt)
		sent := s.udpAccel.SendEth(eth)
		// Same-Tunnel Tiny-Flow Duplication: on cellular, mirror small critical frames (DNS, SYN, ClientHello,
		// small voice/game UDP <= 256 B) onto Primary TCP of the EXACT SAME SoftEther session (same Exit IP!).
		if sent && flagSEUDPCellular.Load() && isSmallCriticalIPv4Packet(ipPkt) {
			if ws := s.pickWriterSlot(ipPkt); ws != nil {
				dupEth := make([]byte, frameLen)
				copy(dupEth, eth)
				select {
				case ws.tx <- dupEth:
				default:
				}
			}
		}
		seEthScratchPool.Put(sc)
		if sent {
			return len(ipPkt), nil
		}
	}

	ws := s.pickWriterSlot(ipPkt)
	if ws == nil {
		return 0, net.ErrClosed
	}
	eth := make([]byte, frameLen)
	copy(eth[0:6], s.gwMAC[:])
	copy(eth[6:12], s.clientMAC[:])
	eth[12], eth[13] = 0x08, 0x00
	copy(eth[14:], ipPkt)

	select {
	case ws.tx <- eth:
	default:
		// Drop single frame on extreme queue burst instead of stalling gVisor/TCP ACKs.
	}
	return len(ipPkt), nil
}

func (s *softEtherTransport) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.baseCancel != nil {
			s.baseCancel()
		}
		close(s.doneCh)
		if s.udpAccel != nil {
			s.udpAccel.Close()
		}
		s.wMu.Lock()
		for _, ws := range s.writers {
			_ = ws.conn.Close()
		}
		s.writers = nil
		s.wMu.Unlock()
		s.activeConns.Store(0)
	})
	return nil
}

func (s *softEtherTransport) addChannel(id int, conn net.Conn, br *bufio.Reader) {
	s.addChannelWithStrat(id, conn, br, DesyncStratPlain)
}

func (s *softEtherTransport) addChannelWithStrat(id int, conn net.Conn, br *bufio.Reader, strat string) {
	if s.closed.Load() {
		_ = conn.Close()
		return
	}
	ws := &seWriterSlot{
		id:    id,
		conn:  conn,
		tx:    make(chan []byte, 1024),
		strat: strat,
	}
	s.wMu.Lock()
	if s.closed.Load() {
		s.wMu.Unlock()
		_ = conn.Close()
		return
	}
	s.writers = append(s.writers, ws)
	s.activeConns.Store(int32(len(s.writers)))
	s.wMu.Unlock()

	chDone := make(chan struct{})
	nextKeepaliveDelay := func() time.Duration {
		if flagSEPowerIdle.Load() || s.UDPAccelReady() {
			return seAlignedKeepaliveInterval(sePowerIdleKeepalive)
		}
		return nextSEKeepaliveInterval()
	}

	// Writer goroutine coalesces queued Ethernet frames into batched SoftEther blocks + keepalive.
	go func() {
		defer conn.Close()
		ka := time.NewTimer(nextKeepaliveDelay())
		defer ka.Stop()
		coalTimer := time.NewTimer(time.Hour)
		if !coalTimer.Stop() {
			select {
			case <-coalTimer.C:
			default:
			}
		}
		defer coalTimer.Stop()
		batch := make([][]byte, 0, 32)
		var lastTxNano, lastDeadlineNano int64
		for {
			select {
			case <-s.doneCh:
				return
			case <-chDone:
				return
			case first := <-ws.tx:
				batch = append(batch[:0], first)
				for len(batch) < 32 {
					select {
					case extra := <-ws.tx:
						batch = append(batch, extra)
					default:
						goto maybeCoalesce
					}
				}
			maybeCoalesce:
				// Track A1: coalesce ONLY a lone short frame (<520B) for <=1ms to merge concurrent inner
				// SYN/ClientHello bursts into one multi-frame SoftEther TLS record; 0ms delay on bulk!
				if IsChameleonBypassEnabled() && len(batch) == 1 && len(first) < seChameleonCoalesceMaxBytes {
					coalTimer.Reset(seChameleonCoalesceWindow)
					select {
					case extra := <-ws.tx:
						if !coalTimer.Stop() {
							select {
							case <-coalTimer.C:
							default:
							}
						}
						batch = append(batch, extra)
						for len(batch) < 32 {
							select {
							case more := <-ws.tx:
								batch = append(batch, more)
							default:
								goto coalescedDone
							}
						}
					coalescedDone:
						chameleonCoalescedBatches.Add(1)
					case <-coalTimer.C:
					case <-s.doneCh:
						return
					case <-chDone:
						return
					}
				}
				nowNano := time.Now().UnixNano()
				if nowNano-lastDeadlineNano >= int64(time.Second) {
					_ = conn.SetWriteDeadline(time.Unix(0, nowNano).Add(10 * time.Second))
					lastDeadlineNano = nowNano
				}
				nSent, err := sendSEEthBatchCounted(conn, batch)
				if err != nil {
					return
				}
				lastTxNano = nowNano
				ws.txBytes.Add(int64(nSent))
				ws.txPkts.Add(estimateWireTCPSegments(nSent))
				ws.awaitingRxSinceNano.CompareAndSwap(0, nowNano)
				s.maybeRotateChannel(ws)
			case <-ka.C:
				nowNano := time.Now().UnixNano()
				minQuiet := int64(4 * time.Second)
				if flagSEPowerIdle.Load() || s.UDPAccelReady() {
					minQuiet = int64(12 * time.Second)
				}
				if lastTxNano == 0 || nowNano-lastTxNano >= minQuiet {
					_ = conn.SetWriteDeadline(time.Unix(0, nowNano).Add(6 * time.Second))
					lastDeadlineNano = nowNano
					if err := sendSEKeepalive(conn); err != nil {
						return
					}
					lastTxNano = nowNano
				}
				ka.Reset(nextKeepaliveDelay())
			}
		}
	}()

	// Reader goroutine demuxes ARP auto-replies and delivers IPv4 frames into rxCh.
	go func() {
		defer func() {
			close(chDone)
			_ = conn.Close()
			s.wMu.Lock()
			kept := s.writers[:0]
			for _, cur := range s.writers {
				if cur.id != id {
					kept = append(kept, cur)
				}
			}
			for i := len(kept); i < len(s.writers); i++ {
				s.writers[i] = nil
			}
			s.writers = kept
			rem := len(kept)
			s.activeConns.Store(int32(rem))
			s.wMu.Unlock()
			if rem == 0 {
				_ = s.Close()
			}
		}()
		for !s.closed.Load() {
			frames, nRead, err := recvSEEthBatchCounted(br)
			if err != nil {
				if !s.closed.Load() && !ws.retiring.Load() && IsChameleonBypassEnabled() && !s.UDPAccelReady() && ws.isIn16KBDangerWindow() {
					s.trigger16KBCarousel(ws)
				}
				return
			}
			ws.awaitingRxSinceNano.Store(0)
			ws.rxBytes.Add(int64(nRead))
			if nRead > 0 {
				ws.rxPkts.Add(estimateWireTCPSegments(nRead))
			}
			s.lastRxNano.Store(time.Now().UnixNano())
			for _, fr := range frames {
				s.handleInboundEthFrame(fr, ws.tx)
			}
			s.maybeRotateChannel(ws)
		}
	}()
}

func (s *softEtherTransport) handleInboundEthFrame(fr []byte, replyTx chan []byte) {
	if s.closed.Load() {
		return
	}
	s.lastRxNano.Store(time.Now().UnixNano())
	if len(fr) >= 42 && fr[12] == 0x08 && fr[13] == 0x06 {
		if rep := MaybeBuildSEARPReply(fr, s.clientMAC, s.localIP); rep != nil {
			tx := replyTx
			if tx == nil {
				s.wMu.RLock()
				if len(s.writers) > 0 {
					tx = s.writers[0].tx
				}
				s.wMu.RUnlock()
			}
			if tx != nil {
				select {
				case tx <- rep:
				default:
				}
			}
		}
		return
	}
	if len(fr) >= 34 && fr[12] == 0x08 && fr[13] == 0x00 {
		ipPkt := fr[14:]
		select {
		case s.rxCh <- ipPkt:
		default:
		}
	}
}

var (
	seClassicTLSMu  sync.RWMutex
	seClassicTLSMap = make(map[string]time.Time, 64)

	se16KBMu  sync.RWMutex
	se16KBMap = make(map[string]time.Time, 64)

	seUTLSChromePQHits      atomic.Uint64
	seUTLSChromeClassicHits atomic.Uint64
)

func isSE16KBEndpoint(endpoint string) bool {
	if endpoint == "" {
		return false
	}
	se16KBMu.RLock()
	exp, ok := se16KBMap[endpoint]
	se16KBMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		se16KBMu.Lock()
		delete(se16KBMap, endpoint)
		se16KBMu.Unlock()
		return false
	}
	return true
}

func markSE16KBEndpoint(endpoint string) {
	if endpoint == "" {
		return
	}
	se16KBMu.Lock()
	if len(se16KBMap) > 256 {
		se16KBMap = make(map[string]time.Time, 64)
	}
	se16KBMap[endpoint] = time.Now().Add(15 * time.Minute)
	se16KBMu.Unlock()
}

// clearSE16KBEndpoint heals a previously flagged endpoint once any single TCP channel crosses 64 KiB.
func clearSE16KBEndpoint(endpoint string) {
	if endpoint == "" {
		return
	}
	se16KBMu.Lock()
	delete(se16KBMap, endpoint)
	se16KBMu.Unlock()
}

// ResetSE16KBCache clears cached 16 KiB-throttled SoftEther endpoints on network switches.
func ResetSE16KBCache() {
	se16KBMu.Lock()
	clear(se16KBMap)
	se16KBMu.Unlock()
}

func wrapControlMSSDialer(dialer tunnel.SimpleDialer, mss int) tunnel.SimpleDialer {
	nd, ok := dialer.(*net.Dialer)
	if !ok || nd == nil || mss < 536 {
		return dialer
	}
	prevCtrl := nd.Control
	cp := *nd
	cp.Control = func(network, address string, c syscall.RawConn) error {
		if prevCtrl != nil {
			if err := prevCtrl(network, address, c); err != nil {
				return err
			}
		}
		if err := setTCPMaxSegOption(network, c, mss); err == nil {
			chameleonControlMSSHits.Add(1)
		}
		return nil
	}
	return &cp
}

// SoftEtherUTLSStats returns cumulative successful uTLS handshakes split by
// Chrome 133 PQ (X25519MLKEM768) vs Chrome 120 classic fallback.
func SoftEtherUTLSStats() (chromePQ, chromeClassic uint64) {
	return seUTLSChromePQHits.Load(), seUTLSChromeClassicHits.Load()
}

func isSEClassicEndpoint(endpoint string) bool {
	seClassicTLSMu.RLock()
	exp, ok := seClassicTLSMap[endpoint]
	seClassicTLSMu.RUnlock()
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		seClassicTLSMu.Lock()
		delete(seClassicTLSMap, endpoint)
		seClassicTLSMu.Unlock()
		return false
	}
	return true
}

func markSEClassicEndpoint(endpoint string) {
	seClassicTLSMu.Lock()
	if len(seClassicTLSMap) > 512 {
		seClassicTLSMap = make(map[string]time.Time, 64)
	}
	seClassicTLSMap[endpoint] = time.Now().Add(30 * time.Minute)
	seClassicTLSMu.Unlock()
}

func dialSoftEtherTLSOnce(ctx context.Context, dialer tunnel.SimpleDialer, endpoint, sni string, disableDPISplit bool, useUTLS bool, helloID utls.ClientHelloID) (net.Conn, *bufio.Reader, string, error) {
	rawConn, err := dialer.DialContext(ctx, "tcp4", endpoint)
	if err != nil {
		return nil, nil, DesyncStratPlain, err
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	var dc *DesyncTLSConn
	strat := DesyncStratPlain
	wireConn := rawConn
	if !disableDPISplit && (IsDesyncTLSRecordSplitEnabled() || IsDesyncWssizeEnabled()) {
		strat = GlobalSoftEtherCircular().Pick(endpoint)
		if !IsDesyncTLSRecordSplitEnabled() {
			strat = DesyncStratPlain
		} else if !IsChameleonBypassEnabled() && (strat == DesyncStratTTLDisorderMidSLD || strat == DesyncStratOOBMidSLD) {
			strat = DesyncStratTCPSplitMidSLD
		}
		dc = NewDesyncTLSConn(rawConn, strat, IsDesyncWssizeEnabled())
		wireConn = dc
	}

	dl := time.Now().Add(4 * time.Second)
	if ctxDL, ok := ctx.Deadline(); ok {
		dl = ctxDL
	}

	var outConn net.Conn
	var hsErr error
	if useUTLS {
		// Mimic genuine Chrome TLS ClientHello (Chrome 133 carries X25519MLKEM768 hybrid PQ key_share,
		// GREASE, shuffled extensions, and authentic browser JA3/JA4 instead of Go's crypto/tls signature).
		uConn := utls.UClient(wireConn, &utls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // SoftEther uses self-signed hub certs; TLS wraps anonymous VPNGate session
			MinVersion:         utls.VersionTLS12,
		}, helloID)
		_ = uConn.SetDeadline(dl)
		hsErr = uConn.HandshakeContext(ctx)
		outConn = uConn
	} else {
		tlsConn := tls.Client(wireConn, &tls.Config{
			ServerName:         sni,
			NextProtos:         pickSoftEtherALPN(),
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		_ = tlsConn.SetDeadline(dl)
		hsErr = tlsConn.HandshakeContext(ctx)
		outConn = tlsConn
	}
	if hsErr != nil {
		_ = outConn.Close()
		return nil, nil, strat, hsErr
	}
	if dc != nil {
		dc.RestoreFullWindow()
		GlobalSoftEtherCircular().RecordSuccess(endpoint, strat)
	}
	if useUTLS {
		if helloID == utls.HelloChrome_133 {
			seUTLSChromePQHits.Add(1)
		} else {
			seUTLSChromeClassicHits.Add(1)
		}
	}
	return outConn, bufio.NewReaderSize(outConn, 64*1024), strat, nil
}

func openSoftEtherTLS(ctx context.Context, dialer tunnel.SimpleDialer, endpoint, sni string, disableDPISplit bool) (net.Conn, *bufio.Reader, error) {
	c, br, _, err := openSoftEtherTLSWithStrat(ctx, dialer, endpoint, sni, disableDPISplit)
	return c, br, err
}

func openSoftEtherTLSWithStrat(ctx context.Context, dialer tunnel.SimpleDialer, endpoint, sni string, disableDPISplit bool) (net.Conn, *bufio.Reader, string, error) {
	if !IsTransportMaskingEnabled() {
		c, br, strat, err := dialSoftEtherTLSOnce(ctx, dialer, endpoint, sni, disableDPISplit, false, utls.ClientHelloID{})
		if err != nil && !disableDPISplit && strat != DesyncStratPlain {
			recordSEFailure(endpoint, strat, err)
		}
		return c, br, strat, err
	}

	preferClassic := isSEClassicEndpoint(endpoint)
	primaryID := utls.HelloChrome_133
	if preferClassic {
		primaryID = utls.HelloChrome_120
	}
	c, br, strat, err := dialSoftEtherTLSOnce(ctx, dialer, endpoint, sni, disableDPISplit, true, primaryID)
	if err == nil {
		return c, br, strat, nil
	}

	// Legacy OpenSSL 1.0/1.1 SoftEther 4.x servers can reject large ~1.7 KB X25519MLKEM768 ClientHello.
	// Retry once with compact Chrome 120 uTLS (still browser JA3/JA4, zero Go TLS signature) and cache it.
	if !preferClassic && ctx.Err() == nil && shouldFallbackFromPQClientHello(err) {
		if dl, hasDL := ctx.Deadline(); !hasDL || time.Until(dl) >= 1200*time.Millisecond {
			if c2, br2, strat2, err2 := dialSoftEtherTLSOnce(ctx, dialer, endpoint, sni, disableDPISplit, true, utls.HelloChrome_120); err2 == nil {
				markSEClassicEndpoint(endpoint)
				return c2, br2, strat2, nil
			}
		}
	}

	if !disableDPISplit && strat != DesyncStratPlain {
		recordSEFailure(endpoint, strat, err)
	}
	return nil, nil, strat, err
}

func dialSEAdditionalChannel(ctx context.Context, dialer tunnel.SimpleDialer, endpoint, ipStr, sni string, disableDPISplit bool, sessionKey []byte) (net.Conn, *bufio.Reader, string, error) {
	c2, br2, strat, derr := openSoftEtherTLSWithStrat(ctx, dialer, endpoint, sni, disableDPISplit)
	if derr != nil {
		return nil, nil, strat, derr
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = c2.SetDeadline(dl)
	}
	if err := sendSEHTTPPost(c2, ipStr, "/vpnsvc/connect.cgi", "image/jpeg", buildSEWatermarkBody()); err != nil {
		_ = c2.Close()
		return nil, nil, strat, err
	}
	hc, _, rerr := recvSEHTTPPack(br2)
	if rerr != nil || hc != 200 {
		_ = c2.Close()
		return nil, nil, strat, fmt.Errorf("se add hello http=%d err=%v", hc, rerr)
	}
	ap := packEncode([]packElem{
		{name: "method", kind: packStr, str: "additional_connect"},
		{name: "session_key", kind: packData, data: sessionKey},
		{name: "client_str", kind: packStr, str: "SoftEther VPN Client"},
		{name: "client_ver", kind: packInt, i32: 438},
		{name: "client_build", kind: packInt, i32: 9760},
	})
	if err := sendSEHTTPPost(c2, ipStr, "/vpnsvc/vpn.cgi", "application/octet-stream", ap); err != nil {
		_ = c2.Close()
		return nil, nil, strat, err
	}
	hc2, wa, rerr2 := recvSEHTTPPack(br2)
	if rerr2 != nil || hc2 != 200 {
		_ = c2.Close()
		return nil, nil, strat, fmt.Errorf("se add join http=%d err=%v", hc2, rerr2)
	}
	if el, has := wa["error"]; has && el.i32 != 0 {
		_ = c2.Close()
		return nil, nil, strat, fmt.Errorf("se add error=%d", el.i32)
	}
	_ = c2.SetDeadline(time.Time{})
	return c2, br2, strat, nil
}

func shouldFallbackFromPQClientHello(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "handshake") ||
		strings.Contains(low, "record overflow") ||
		strings.Contains(low, "protocol version") ||
		strings.Contains(low, "illegal parameter") ||
		strings.Contains(low, "decode error") ||
		strings.Contains(low, "unexpected message") ||
		strings.Contains(low, "eof") ||
		strings.Contains(low, "reset")
}

func recordSEFailure(endpoint, strat string, err error) {
	reason := "timeout"
	low := strings.ToLower(err.Error())
	if strings.Contains(low, "reset") || strings.Contains(low, "eof") {
		reason = "early_rst"
	}
	GlobalSoftEtherCircular().RecordFailure(endpoint, strat, reason)
}

// connectSoftEtherTunnel establishes a native SoftEther SSL-VPN tunnel (TLS 1.2/1.3 + benign fake SNI
// + up to `multiTCP` parallel TCP channels on ONE Exit-IP) and returns a unified *Tunnel.
func connectSoftEtherTunnel(
	ctx context.Context,
	dialer tunnel.SimpleDialer,
	ip netip.Addr,
	port int,
	dnsServers []netip.Addr,
	multiTCP int,
	customMTU int,
	disableDPISplit bool,
	allowUDPAccel bool,
) (*Tunnel, int, error) {
	if multiTCP < 1 {
		multiTCP = 1
	}
	if multiTCP > 8 {
		multiTCP = 8
	}
	ipStr := ip.String()
	endpoint := net.JoinHostPort(ipStr, strconv.Itoa(port))
	sni := pickSoftEtherSNI(ip, port)

	known16KB := IsChameleonBypassEnabled() && isSE16KBEndpoint(endpoint)
	primaryDialer := dialer
	// Track A4: clamp TCP_MAXSEG=536 ONLY on known 16 KiB-throttled endpoints when UDP-Accel is eligible
	// so bulk TCP relays keep full native MSS 1460 while control-channel PQ ClientHello fragments in-kernel.
	if known16KB && allowUDPAccel && IsSoftEtherUDPAccelEnabled() && flagUDPNetHealth.Load() && !disableDPISplit {
		primaryDialer = wrapControlMSSDialer(dialer, 536)
	}

	primary, br, primaryStrat, err := openSoftEtherTLSWithStrat(ctx, primaryDialer, endpoint, sni, disableDPISplit)
	if err != nil {
		return nil, 0, err
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = primary.Close()
		}
	}()

	if dl, ok := ctx.Deadline(); ok {
		_ = primary.SetDeadline(dl)
	}
	if err := sendSEHTTPPost(primary, ipStr, "/vpnsvc/connect.cgi", "image/jpeg", buildSEWatermarkBody()); err != nil {
		return nil, 0, err
	}
	code1, hello, err := recvSEHTTPPack(br)
	if err != nil || code1 != 200 {
		return nil, 0, fmt.Errorf("se hello http=%d err=%v", code1, err)
	}
	if _, ok := hello["random"]; !ok {
		return nil, 0, errors.New("se: missing hello random")
	}

	var udpKeys *seUDPAccelKeys
	if allowUDPAccel && IsSoftEtherUDPAccelEnabled() && flagUDPNetHealth.Load() {
		if k, kerr := prepareSEUDPAccelSocket(); kerr == nil {
			udpKeys = k
			defer func() { udpKeys.close() }()
		}
	}

	reqMaxConn := multiTCP
	if IsChameleonBypassEnabled() && multiTCP >= 2 && multiTCP < 8 {
		// Reserve +2 spare slots in server s->MaxConnection (Protocol.c:3414) for zero-gap
		// make-before-break Sub-16KB channel rotation without spawning extra idle sockets upfront.
		reqMaxConn = multiTCP + 2
		if reqMaxConn > 8 {
			reqMaxConn = 8
		}
	}
	authElems := []packElem{
		{name: "method", kind: packStr, str: "login"},
		{name: "hubname", kind: packStr, str: "VPNGATE"},
		{name: "username", kind: packStr, str: "vpn"},
		{name: "authtype", kind: packInt, i32: 0}, // anonymous
		{name: "client_str", kind: packStr, str: "SoftEther VPN Client"},
		{name: "client_ver", kind: packInt, i32: 438},
		{name: "client_build", kind: packInt, i32: 9760},
		{name: "protocol", kind: packInt, i32: 0}, // TCP
		{name: "hello", kind: packStr, str: "SoftEther VPN Client"},
		{name: "version", kind: packInt, i32: 438},
		{name: "build", kind: packInt, i32: 9760},
		{name: "client_id", kind: packInt, i32: 1},
		{name: "max_connection", kind: packInt, i32: uint32(reqMaxConn)},
		{name: "use_encrypt", kind: packInt, i32: 1},
		{name: "use_compress", kind: packInt, i32: 0},
		{name: "half_connection", kind: packInt, i32: 0},
	}
	if udpKeys != nil {
		authElems = udpKeys.appendLoginPackElems(authElems)
	}
	authBody := packEncode(authElems)
	if err := sendSEHTTPPost(primary, ipStr, "/vpnsvc/vpn.cgi", "application/octet-stream", authBody); err != nil {
		return nil, 0, err
	}
	code2, welcome, err := recvSEHTTPPack(br)
	if err != nil || code2 != 200 {
		return nil, 0, fmt.Errorf("se welcome http=%d err=%v", code2, err)
	}
	if el, ok := welcome["error"]; ok && el.i32 != 0 {
		return nil, 0, fmt.Errorf("se auth error=%d", el.i32)
	}
	skEl, ok := welcome["session_key"]
	if !ok || len(skEl.data) == 0 {
		return nil, 0, errors.New("se: missing session_key")
	}
	sessionKey := append([]byte(nil), skEl.data...)
	serverMaxConn := 1
	if mc, ok := welcome["max_connection"]; ok && mc.i32 >= 1 {
		serverMaxConn = int(mc.i32)
		if serverMaxConn > reqMaxConn {
			serverMaxConn = reqMaxConn
		}
	}
	granted := serverMaxConn
	if granted > multiTCP {
		granted = multiTCP
	}

	// Generate locally administered virtual MAC (`5E:52:47:...`) and DHCP XID.
	var rnd [7]byte
	_, _ = rand.Read(rnd[:])
	for i := 0; i < 3; i++ {
		if rnd[i] == 0 {
			rnd[i] = 1
		}
	}
	clientMAC := [6]byte{0x5E, 0x52, 0x47, rnd[0], rnd[1], rnd[2]}
	xid := binary.BigEndian.Uint32(rnd[3:7])
	if xid == 0 {
		xid = 1
	}

	// L2 Ethernet DHCP DISCOVER -> OFFER -> REQUEST -> ACK
	disc := buildDHCPFrame(clientMAC, xid, 1, [4]byte{}, [4]byte{})
	if err := sendSEEthBatch(primary, [][]byte{disc}); err != nil {
		return nil, 0, err
	}
	var offer seDHCPLease
	gotOffer := false
	for tries := 0; tries < 24 && !gotOffer; tries++ {
		frames, rerr := recvSEEthBatch(br)
		if rerr != nil {
			return nil, 0, fmt.Errorf("se dhcp offer: %w", rerr)
		}
		for _, fr := range frames {
			if l, ok := parseDHCPReply(fr, xid, 2); ok {
				offer = l
				gotOffer = true
				break
			}
		}
	}
	if !gotOffer {
		return nil, 0, errors.New("se: no DHCP OFFER")
	}
	reqFrame := buildDHCPFrame(clientMAC, xid, 3, offer.ip.As4(), offer.serverID)
	if err := sendSEEthBatch(primary, [][]byte{reqFrame}); err != nil {
		return nil, 0, err
	}
	lease := offer
	for tries := 0; tries < 24; tries++ {
		frames, rerr := recvSEEthBatch(br)
		if rerr != nil {
			break
		}
		foundAck := false
		for _, fr := range frames {
			if l, ok := parseDHCPReply(fr, xid, 5); ok {
				lease = l
				foundAck = true
				break
			}
		}
		if foundAck {
			break
		}
	}

	// Clear handshake deadline for steady-state tunnel traffic.
	_ = primary.SetDeadline(time.Time{})

	if len(dnsServers) == 0 {
		dnsServers = []netip.Addr{
			netip.MustParseAddr("8.8.8.8"),
			netip.MustParseAddr("1.1.1.1"),
		}
	}
	seMTU := 1360
	if IsStealthTCPFingerprintEnabled() {
		// SoftEther SSL-VPN carries Ethernet frames over a TCP TLS stream (seMaxEthFrame=1522),
		// so standard Ethernet/Wi-Fi MTU 1500 (TCP MSS 1460) fits with zero L3 fragmentation
		// and prevents passive p0f / browserleaks "VPN / Generic Tunnel MTU" flagging.
		seMTU = 1500
	}
	if customMTU >= 576 && customMTU < seMTU {
		seMTU = customMTU
	}
	netStk, err := newOVPNNetStack(lease.ip, dnsServers, seMTU)
	if err != nil {
		return nil, 0, err
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	seTr := &softEtherTransport{
		clientMAC:     clientMAC,
		gwMAC:         lease.gwMAC,
		localIP:       lease.ip.As4(),
		endpoint:      endpoint,
		rxCh:          make(chan []byte, 4096),
		serverMaxConn: serverMaxConn,
		targetConns:   granted,
		carouselSem:   make(chan struct{}, 2),
		baseCtx:       baseCtx,
		baseCancel:    baseCancel,
		doneCh:        make(chan struct{}),
		dialAddFn: func(dCtx context.Context) (net.Conn, *bufio.Reader, string, error) {
			return dialSEAdditionalChannel(dCtx, dialer, endpoint, ipStr, sni, disableDPISplit, sessionKey)
		},
	}
	if known16KB {
		seTr.carouselActive.Store(true)
	}
	seTr.nextChanID.Store(int32(granted))
	seTr.lastRxNano.Store(time.Now().UnixNano())
	if IsTransportMaskingEnabled() {
		_ = sendSEInitialPaddingKeepalive(primary)
	}
	if udpKeys != nil {
		seTr.udpAccel = startSEUDPAccelFromWelcome(udpKeys, welcome, ip, func(fr []byte) {
			seTr.handleInboundEthFrame(fr, nil)
		})
	}
	closeOnErr = false
	seTr.addChannelWithStrat(0, primary, br, primaryStrat)
	seTr.startCarouselWatchdog()

	// Spawn additional parallel TLS 1.3 TCP sockets concurrently after primary DHCP lease
	// so full multi-TCP throughput activates in ~1 handshake RTT instead of serially over 3-10s.
	if granted > 1 {
		go func() {
			var cwg sync.WaitGroup
			for cid := 1; cid < granted; cid++ {
				if seTr.closed.Load() {
					break
				}
				cwg.Add(1)
				go func(chanID int) {
					defer cwg.Done()
					if seTr.closed.Load() {
						return
					}
					subCtx, cancel := context.WithTimeout(seTr.baseCtx, 3500*time.Millisecond)
					defer cancel()
					c2, br2, strat2, derr := seTr.dialAddFn(subCtx)
					if derr != nil || c2 == nil {
						return
					}
					if seTr.closed.Load() {
						_ = c2.Close()
						return
					}
					seTr.addChannelWithStrat(chanID, c2, br2, strat2)
				}(cid)
			}
			cwg.Wait()
		}()
	}

	protoLabel := fmt.Sprintf("se×%d", granted)
	if seTr.udpAccel != nil {
		protoLabel = fmt.Sprintf("se×%d+u", granted)
	}
	tun := newTunnelFromTransport(
		seTr,
		netStk,
		lease.ip,
		seMTU,
		endpoint,
		protoLabel,
		fmt.Sprintf("se_multi%d", granted),
		&seTr.lastRxNano,
		&seTr.activeConns,
	)
	return tun, granted, nil
}
