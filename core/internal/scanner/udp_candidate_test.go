package scanner

import (
	"testing"

	"resigate/core/internal/catalog"
)

func TestIsUDPCandidateIgnoresVPNGateComments(t *testing.T) {
	// Every real VPNGate CSV profile embeds this comment right above "proto tcp".
	vpngateTCP := []byte("# Specify the underlying protocol beyond the Internet.\n# Specify either 'proto tcp' or 'proto udp'.\nproto tcp\nremote 1.2.3.4 443\n")
	if isUDPCandidate(catalog.Candidate{Proto: "tcp", OVPNRaw: vpngateTCP}) {
		t.Fatalf("explicit tcp candidate with 'proto udp' comment misclassified as UDP")
	}
	if isUDPCandidate(catalog.Candidate{Proto: "", OVPNRaw: vpngateTCP}) {
		t.Fatalf("blank-proto tcp candidate with 'proto udp' comment misclassified as UDP")
	}
	if !isUDPCandidate(catalog.Candidate{Proto: "udp", OVPNRaw: []byte("proto tcp\n")}) {
		t.Fatalf("explicit udp candidate must return true")
	}
	vpngateUDP := []byte("# Specify either 'proto tcp' or 'proto udp'.\nproto udp\nremote 1.2.3.4 1195\n")
	if !isUDPCandidate(catalog.Candidate{Proto: "", OVPNRaw: vpngateUDP}) {
		t.Fatalf("active 'proto udp' directive must return true")
	}
	remoteUDP := []byte("; proto tcp\nremote 1.2.3.4 1195 udp4\n")
	if !isUDPCandidate(catalog.Candidate{Proto: "", OVPNRaw: remoteUDP}) {
		t.Fatalf("active 'remote ... udp4' directive must return true")
	}
}
