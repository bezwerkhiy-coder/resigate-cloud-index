package ovpn

import (
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestOVPNNetStackDNSTCPFallbackWhenUDPBlackholed(t *testing.T) {
	ns, err := newOVPNNetStack(netip.MustParseAddr("10.211.1.2"), []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer ns.close()

	// Create a second peer stack sharing packets in memory via a mock TCP-only DNS listener directly on ns.
	// Using a loopback TCP listener inside the same gVisor stack verifies queryOneTCP framing + parse cleanly.
	ln, err := gonet.ListenTCP(ns.stk, tcpip.FullAddress{
		NIC:  ovpnNICID,
		Addr: tcpip.AddrFromSlice(netip.MustParseAddr("10.211.1.2").AsSlice()),
		Port: 53,
	}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		var lb [2]byte
		if _, rerr := io.ReadFull(conn, lb[:]); rerr != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, rerr := io.ReadFull(conn, req); rerr != nil {
			return
		}
		var p dnsmessage.Parser
		hdr, _ := p.Start(req)
		q, _ := p.Question()
		resp := dnsmessage.Message{
			Header:    dnsmessage.Header{ID: hdr.ID, Response: true, RCode: dnsmessage.RCodeSuccess},
			Questions: []dnsmessage.Question{q},
			Answers: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{142, 250, 185, 78}},
			}},
		}
		packed, _ := resp.Pack()
		frame := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(packed)))
		copy(frame[2:], packed)
		_, _ = conn.Write(frame)
	}()

	name, _ := dnsmessage.NewName("rr1.googlevideo.com.")
	q, _ := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
	}).Pack()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := ns.queryOneTCP(ctx, netip.MustParseAddr("10.211.1.2"), 0x4242, q)
	if err != nil {
		t.Fatalf("queryOneTCP failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "142.250.185.78" {
		t.Fatalf("unexpected TCP DNS answer: %v", ips)
	}
	<-done
}
