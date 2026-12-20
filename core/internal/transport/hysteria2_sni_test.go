package transport

import (
	"testing"
)

func TestParseHysteria2URISanitizesDirtySNI(t *testing.T) {
	cases := []struct {
		uri  string
		want string
	}{
		{"hy2://pw@3.16.50.88:443?insecure=1&sni=off#test", ""},
		{"hy2://pw@138.2.73.238:50160?insecure=1&sni=138.2.73.238%2Csg#test", "138.2.73.238"},
		{"hy2://pw@129.225.181.46:8443?insecure=1&sni=bing.com%25252cjp%25252cjp#test", "bing.com"},
		{"hy2://pw@202.146.222.89:443?insecure=1&sni=https%3A%2F%2Ft.me%2Fclashv8#test", "t.me"},
		{"hysteria2://pw@152-69-231-175.liao.kdns.fr:50160?sni=127.0.0.1#test", "152-69-231-175.liao.kdns.fr"},
		{"hy2://pw@example.com:443?sni=cdn.example.com#test", "cdn.example.com"},
	}
	for _, tc := range cases {
		cfg, err := ParseHysteria2URI(tc.uri)
		if err != nil {
			t.Fatalf("ParseHysteria2URI(%q) error: %v", tc.uri, err)
		}
		if cfg.SNI != tc.want {
			t.Errorf("ParseHysteria2URI(%q) SNI = %q, want %q", tc.uri, cfg.SNI, tc.want)
		}
	}
}
