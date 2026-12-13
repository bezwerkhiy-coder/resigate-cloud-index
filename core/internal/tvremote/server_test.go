package tvremote

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"resigate/core/internal/engine"
)

func TestTVRemoteLANOnlyAndValidation(t *testing.T) {
	eng := engine.New()
	srv := New(eng)

	mux := http.NewServeMux()
	mux.HandleFunc("/", srv.handleIndex)
	mux.HandleFunc("/api/rule", srv.handleAddRule)
	mux.HandleFunc("/api/countries", srv.handleCountries)
	mux.HandleFunc("/proxy.pac", srv.handleProxyPAC)
	h := requireLANMiddleware(mux)

	// Public WAN peer must receive 403 Forbidden.
	wanReq := httptest.NewRequest(http.MethodGet, "/", nil)
	wanReq.RemoteAddr = "8.8.8.8:54321"
	wanRec := httptest.NewRecorder()
	h.ServeHTTP(wanRec, wanReq)
	if wanRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for WAN client, got %d", wanRec.Code)
	}

	// LAN peer receives HTML containing esc() XSS mitigation.
	lanReq := httptest.NewRequest(http.MethodGet, "/", nil)
	lanReq.RemoteAddr = "192.168.1.55:54321"
	lanRec := httptest.NewRecorder()
	h.ServeHTTP(lanRec, lanReq)
	if lanRec.Code != http.StatusOK || !strings.Contains(lanRec.Body.String(), "function esc(") {
		t.Fatalf("expected 200 with esc() sanitizer for LAN client, got %d", lanRec.Code)
	}

	// Invalid rule (bad CIDR) must return 400 Bad Request.
	badRule := httptest.NewRequest(http.MethodPost, "/api/rule", strings.NewReader(`{"type":"cidr","value":"not-a-cidr","action":"proxy"}`))
	badRule.RemoteAddr = "192.168.1.55:54322"
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badRule)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid CIDR rule, got %d", badRec.Code)
	}

	// Valid rule succeeds.
	okRule := httptest.NewRequest(http.MethodPost, "/api/rule", strings.NewReader(`{"type":"suffix","value":"example.org","action":"direct"}`))
	okRule.RemoteAddr = "192.168.1.55:54323"
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okRule)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid rule, got %d: %s", okRec.Code, okRec.Body.String())
	}

	// /proxy.pac honors KillSwitch (default true -> no "; DIRECT" fallback).
	pacReq := httptest.NewRequest(http.MethodGet, "/proxy.pac", nil)
	pacReq.Host = "192.168.1.10:17899"
	pacReq.RemoteAddr = "192.168.1.55:54324"
	pacRec := httptest.NewRecorder()
	h.ServeHTTP(pacRec, pacReq)
	if pacRec.Code != http.StatusOK || strings.Contains(pacRec.Body.String(), "; DIRECT") {
		t.Fatalf("expected 200 PAC without '; DIRECT' under KillSwitch, got %d:\n%s", pacRec.Code, pacRec.Body.String())
	}
}
