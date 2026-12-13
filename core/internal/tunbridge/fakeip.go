package tunbridge

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
)

const (
	fakeIPBase uint32 = 198<<24 | 18<<16 | 0<<8 | 16 // 198.18.0.16 (RFC 2544 benchmark range)
	fakeIPSpan        = 16384
)

// IsFakeIP reports whether ip falls inside the reserved RFC 2544 FakeIP range (`198.18.0.0/15`).
func IsFakeIP(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	b := ip.As4()
	return b[0] == 198 && (b[1] == 18 || b[1] == 19)
}

// IsFakeIPString reports whether s parses as an IPv4 FakeIP address (`198.18.0.0/15`).
func IsFakeIPString(s string) bool {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return false
	}
	return IsFakeIP(a.Unmap())
}

type fakeIPEntry struct {
	ip     netip.Addr
	domain string
}

// FakeIPPool assigns deterministic short-TTL synthetic IPv4 addresses (`198.18.0.16..`)
// to proxied domains in TUN mode, eliminating 1 remote DNS RTT, shared-CDN reverse-DNS
// collisions, and DNS-vs-slot geo mismatches.
type FakeIPPool struct {
	mu         sync.Mutex
	maxEntries int
	domToElem  map[string]*list.Element
	ipToDom    map[netip.Addr]string
	lru        *list.List
	cursor     uint32
}

// NewFakeIPPool constructs a bounded LRU FakeIP pool (clamped to `64..16384`).
func NewFakeIPPool(maxEntries int) *FakeIPPool {
	if maxEntries < 64 {
		maxEntries = 64
	}
	if maxEntries > fakeIPSpan {
		maxEntries = fakeIPSpan
	}
	return &FakeIPPool{
		maxEntries: maxEntries,
		domToElem:  make(map[string]*list.Element, 512),
		ipToDom:    make(map[netip.Addr]string, 512),
		lru:        list.New(),
	}
}

// Allocate returns an existing or freshly leased FakeIP for domain (promoting it in LRU).
func (p *FakeIPPool) Allocate(domain string) netip.Addr {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	p.mu.Lock()
	defer p.mu.Unlock()
	if el, ok := p.domToElem[clean]; ok {
		p.lru.MoveToBack(el)
		return el.Value.(fakeIPEntry).ip
	}
	var ip netip.Addr
	if len(p.ipToDom) >= p.maxEntries {
		if front := p.lru.Front(); front != nil {
			old := p.lru.Remove(front).(fakeIPEntry)
			delete(p.domToElem, old.domain)
			delete(p.ipToDom, old.ip)
			ip = old.ip
		}
	}
	if !ip.IsValid() {
		for i := 0; i < p.maxEntries; i++ {
			v := fakeIPBase + (p.cursor % uint32(p.maxEntries))
			p.cursor++
			cand := netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
			if _, used := p.ipToDom[cand]; !used {
				ip = cand
				break
			}
		}
	}
	el := p.lru.PushBack(fakeIPEntry{ip: ip, domain: clean})
	p.domToElem[clean] = el
	p.ipToDom[ip] = clean
	return ip
}

// LookupDomain returns the original domain for a FakeIP, if currently leased.
func (p *FakeIPPool) LookupDomain(ip netip.Addr) (string, bool) {
	if p == nil || !IsFakeIP(ip) {
		return "", false
	}
	p.mu.Lock()
	dom, ok := p.ipToDom[ip]
	p.mu.Unlock()
	return dom, ok
}

// Clear drops all FakeIP mappings (called on TUN stop).
func (p *FakeIPPool) Clear() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.domToElem = make(map[string]*list.Element, 256)
	p.ipToDom = make(map[netip.Addr]string, 256)
	p.lru.Init()
	p.cursor = 0
	p.mu.Unlock()
}

// BuildDNSAReply builds a minimal RFC 1035 DNS A response for `query` with a short TTL (e.g. 2s).
func BuildDNSAReply(query []byte, ip netip.Addr, ttlSecs uint32) []byte {
	if len(query) < 17 || !ip.Is4() {
		return nil
	}
	pos := 12
	for pos < len(query) {
		l := int(query[pos])
		pos++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 || pos+l > len(query) {
			return nil
		}
		pos += l
	}
	qEnd := pos + 4
	if qEnd > len(query) {
		return nil
	}
	ip4 := ip.As4()
	out := make([]byte, 0, qEnd+16)
	out = append(out, query[0], query[1])
	out = append(out, 0x80|(query[2]&0x01), 0x80) // QR=1, RD preserved, RA=1, NOERROR
	out = append(out, 0, 1, 0, 1, 0, 0, 0, 0)     // QDCOUNT=1, ANCOUNT=1
	out = append(out, query[12:qEnd]...)
	out = append(out, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01) // ptr 12, TYPE A, CLASS IN
	var tb [4]byte
	binary.BigEndian.PutUint32(tb[:], ttlSecs)
	out = append(out, tb[:]...)
	out = append(out, 0x00, 0x04)
	out = append(out, ip4[:]...)
	return out
}

func isLocalOnlyDomain(qname string) bool {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	if q == "" || !strings.Contains(q, ".") || q == "localhost" {
		return true
	}
	if _, err := netip.ParseAddr(q); err == nil {
		return true
	}
	for _, sfx := range []string{".local", ".lan", ".home", ".internal", ".arpa"} {
		if strings.HasSuffix(q, sfx) {
			return true
		}
	}
	return false
}
