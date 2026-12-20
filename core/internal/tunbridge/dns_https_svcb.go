package tunbridge

import (
	"encoding/binary"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// FilterHTTPSRecordWire inspects an upstream DNS wire response for HTTPS (Type 65) / SVCB (Type 64) records,
// stripping unwanted SvcParams (such as ECH key=5, IPv6 hints key=6, and ALPN h3 key=1 when BlockQUIC is enabled)
// while keeping clean IPv4 hints (key=4), port (key=3), and h2/http1.1 ALPN intact instead of blanking the whole RRset.
func FilterHTTPSRecordWire(raw []byte, stripH3ALPN, stripECH, stripIPv6Hint bool) ([]byte, bool) {
	if len(raw) < 12 {
		return nil, false
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(raw); err != nil {
		return nil, false
	}
	var filteredAns []dnsmessage.Resource
	changed := false
	hadHTTPS := false
	for _, rr := range msg.Answers {
		if rr.Header.Type == dnsmessage.TypeAAAA && stripIPv6Hint {
			changed = true
			continue
		}
		if rr.Header.Type != dnsmessage.Type(65) && rr.Header.Type != dnsmessage.Type(64) {
			filteredAns = append(filteredAns, rr)
			continue
		}
		hadHTTPS = true
		bodyBytes := extractRRWireBody(rr.Body)
		if len(bodyBytes) < 3 {
			continue
		}
		cleanBody, ok := filterSVCBWireData(raw, bodyBytes, stripH3ALPN, stripECH, stripIPv6Hint)
		if !ok {
			changed = true
			continue
		}
		changed = true
		rrCopy := rr
		rrCopy.Body = &dnsmessage.UnknownResource{Type: rr.Header.Type, Data: cleanBody}
		filteredAns = append(filteredAns, rrCopy)
	}
	if !hadHTTPS && !changed {
		return raw, true
	}
	msg.Answers = filteredAns
	if stripIPv6Hint && len(msg.Additionals) > 0 {
		var addKeep []dnsmessage.Resource
		for _, rr := range msg.Additionals {
			if rr.Header.Type != dnsmessage.TypeAAAA {
				addKeep = append(addKeep, rr)
			}
		}
		msg.Additionals = addKeep
	}
	if len(msg.Answers) == 0 && hadHTTPS {
		// No usable HTTPS records remain: emit valid NODATA packet cleanly.
		msg.RCode = dnsmessage.RCodeSuccess
	}
	packed, err := msg.Pack()
	if err != nil {
		return nil, false
	}
	return packed, true
}

func extractRRWireBody(body dnsmessage.ResourceBody) []byte {
	if ur, ok := body.(*dnsmessage.UnknownResource); ok && ur != nil {
		return ur.Data
	}
	return nil
}

func filterSVCBWireData(fullPkt, rdata []byte, stripH3ALPN, stripECH, stripIPv6Hint bool) ([]byte, bool) {
	if len(rdata) < 3 {
		return nil, false
	}
	out := make([]byte, 0, len(rdata))
	// SvcPriority (2 bytes)
	out = append(out, rdata[0], rdata[1])
	pos := 2

	// TargetName (RFC 1035 wire domain name; may contain root 0x00 or compression pointer >=0xC0).
	nameWire, nextPos, ok := expandWireName(fullPkt, rdata, pos)
	if !ok {
		return nil, false
	}
	out = append(out, nameWire...)
	pos = nextPos

	// SvcParams: repeated [key(u16), len(u16), val(len)] in strictly increasing key order.
	for pos < len(rdata) {
		if pos+4 > len(rdata) {
			return nil, false
		}
		key := binary.BigEndian.Uint16(rdata[pos : pos+2])
		vlen := int(binary.BigEndian.Uint16(rdata[pos+2 : pos+4]))
		pos += 4
		if pos+vlen > len(rdata) {
			return nil, false
		}
		val := rdata[pos : pos+vlen]
		pos += vlen

		if stripECH && key == 5 { // ech (ECHConfig)
			continue
		}
		if stripIPv6Hint && key == 6 { // ipv6hint
			continue
		}
		if stripH3ALPN && key == 1 { // alpn
			cleanALPN := filterALPNExcludeH3(val)
			if len(cleanALPN) == 0 {
				continue
			}
			var hdr [4]byte
			binary.BigEndian.PutUint16(hdr[0:2], key)
			binary.BigEndian.PutUint16(hdr[2:4], uint16(len(cleanALPN)))
			out = append(out, hdr[:]...)
			out = append(out, cleanALPN...)
			continue
		}
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], key)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(vlen))
		out = append(out, hdr[:]...)
		out = append(out, val...)
	}
	return out, true
}

func filterALPNExcludeH3(raw []byte) []byte {
	var out []byte
	pos := 0
	for pos < len(raw) {
		l := int(raw[pos])
		pos++
		if l <= 0 || pos+l > len(raw) {
			return nil
		}
		proto := string(raw[pos : pos+l])
		pos += l
		low := strings.ToLower(proto)
		if low == "h3" || strings.HasPrefix(low, "h3-") || low == "hq" {
			continue
		}
		out = append(out, byte(l))
		out = append(out, proto...)
	}
	return out
}

func expandWireName(fullPkt, buf []byte, off int) ([]byte, int, bool) {
	if off >= len(buf) {
		return nil, off, false
	}
	var name []byte
	cur := buf
	pos := off
	consumed := 0
	jumped := false
	steps := 0
	for steps < 64 {
		steps++
		if pos >= len(cur) {
			return nil, 0, false
		}
		l := int(cur[pos])
		if l == 0 {
			name = append(name, 0)
			if !jumped {
				consumed = pos + 1
			}
			return name, consumed, true
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(cur) || len(fullPkt) == 0 {
				return nil, 0, false
			}
			if !jumped {
				consumed = pos + 2
				jumped = true
			}
			ptr := int(l&0x3F)<<8 | int(cur[pos+1])
			cur = fullPkt
			pos = ptr
			continue
		}
		if l > 63 || pos+1+l > len(cur) {
			return nil, 0, false
		}
		name = append(name, byte(l))
		name = append(name, cur[pos+1:pos+1+l]...)
		pos += 1 + l
	}
	return nil, 0, false
}
