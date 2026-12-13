package split

import "testing"

func TestIdempotentEarlyPayloadAndYouTubeSplit(t *testing.T) {
	tlsCH := []byte{0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00}
	if !IsTLSClientHello(tlsCH) || !IsIdempotentEarlyPayload(tlsCH) {
		t.Fatal("TLS ClientHello must be idempotent")
	}
	for _, p := range []string{"GET / HTTP/1.1\r\n", "HEAD /x HTTP/1.1\r\n", "OPTIONS * HTTP/1.1\r\n"} {
		if !IsIdempotentEarlyPayload([]byte(p)) {
			t.Fatalf("expected %q idempotent", p)
		}
	}
	for _, p := range []string{"POST /api HTTP/1.1\r\n", "PUT /item HTTP/1.1\r\n", "DELETE /1 HTTP/1.1\r\n", "PATCH /u HTTP/1.1\r\n", "", "\xef\xfe\x01\x02"} {
		if IsIdempotentEarlyPayload([]byte(p)) {
			t.Fatalf("non-idempotent payload %q must NOT be replayed", p)
		}
	}
	if !IsYouTubeMediaHost("rr2---sn-4g5e.googlevideo.com") || !IsYouTubeMediaHost("i.ytimg.com") || IsYouTubeMediaHost("www.youtube.com") {
		t.Fatal("unexpected IsYouTubeMediaHost result")
	}
	if !IsYouTubeControlHost("www.youtube.com") || !IsYouTubeControlHost("youtubei.googleapis.com") || IsYouTubeControlHost("rr2.googlevideo.com") {
		t.Fatal("unexpected IsYouTubeControlHost result")
	}
}
