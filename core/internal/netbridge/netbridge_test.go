package netbridge

import (
	"context"
	"errors"
	"testing"
)

func TestNetBridgeResolveAndContextBinding(t *testing.T) {
	defer RegisterCallbacks(nil, nil)

	RegisterCallbacks(
		func(proto int, srcIP string, srcPort int, dstIP string, dstPort int) string {
			if proto == 17 && dstIP == "149.154.167.91" {
				return "org.telegram.messenger"
			}
			return ""
		},
		func(fd int, netType string) error {
			if fd <= 0 || netType != "cellular" {
				return errors.New("unexpected bind")
			}
			return nil
		},
	)

	pkg := ResolveConnectionOwnerPackage(17, "10.88.0.2", 51234, "149.154.167.91", 443)
	if pkg != "org.telegram.messenger" {
		t.Fatalf("expected org.telegram.messenger, got %q", pkg)
	}
	if cached := LookupRecentIPPackage("149.154.167.91"); cached != "org.telegram.messenger" {
		t.Fatalf("expected cached package lookup, got %q", cached)
	}

	ctx := WithForceNetType(context.Background(), "cellular")
	if got := ForcedNetType(ctx); got != "cellular" {
		t.Fatalf("expected cellular forced netType, got %q", got)
	}
	if err := BindSocketToNetwork(7, "cellular"); err != nil {
		t.Fatalf("unexpected BindSocketToNetwork error: %v", err)
	}
	if err := BindSocketToNetwork(7, "wifi"); err == nil {
		t.Fatal("expected error for wifi mock reject")
	}
}
