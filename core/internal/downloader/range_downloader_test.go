package downloader

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type mockSlotDialer struct {
	slots      []int
	mu         sync.Mutex
	callsByIdx map[int]int
}

func (m *mockSlotDialer) OrderedSlotsForDownload() []int {
	return append([]int(nil), m.slots...)
}

func (m *mockSlotDialer) DialSlot(ctx context.Context, slotIdx int, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	if m.callsByIdx == nil {
		m.callsByIdx = make(map[int]int)
	}
	m.callsByIdx[slotIdx]++
	m.mu.Unlock()
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func TestMultiSlotRangeDownloadAndSHA256Match(t *testing.T) {
	const total = 4 * 1024 * 1024 // 4 MiB -> split across 3 slots in 1 MiB chunks
	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte((i*31 + i/257) & 0xff)
	}
	wantSum := sha256.Sum256(payload)
	modTime := time.Unix(1700000000, 0)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "test_bundle.bin", modTime, bytes.NewReader(payload))
	}))
	defer srv.Close()

	destDir := t.TempDir()
	dialer := &mockSlotDialer{slots: []int{0, 1, 2}}
	mgr := NewManager()

	if err := mgr.Start(context.Background(), srv.URL+"/assets/test_bundle.bin", destDir, dialer); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	var st State
	for time.Now().Before(deadline) {
		st = mgr.State()
		if st.Status == "completed" {
			break
		}
		if st.Status == "error" || st.Status == "canceled" {
			t.Fatalf("unexpected terminal status %s: %s", st.Status, st.Error)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st.Status != "completed" {
		t.Fatalf("download timed out, last state: %+v", st)
	}
	if !st.UsedRange {
		t.Fatal("expected multi-slot download to use HTTP Range")
	}
	if st.DownloadedBytes != total {
		t.Fatalf("expected %d downloaded bytes, got %d", total, st.DownloadedBytes)
	}

	gotBytes, err := os.ReadFile(filepath.Join(destDir, "test_bundle.bin"))
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	gotSum := sha256.Sum256(gotBytes)
	if gotSum != wantSum {
		t.Fatalf("SHA256 mismatch: got %s, want %s", hex.EncodeToString(gotSum[:]), hex.EncodeToString(wantSum[:]))
	}

	dialer.mu.Lock()
	distinctSlots := len(dialer.callsByIdx)
	dialer.mu.Unlock()
	if distinctSlots < 2 {
		t.Fatalf("expected chunks spread across >=2 slots, used only %d", distinctSlots)
	}
}

func TestSingleStreamFallbackWhenRangeUnsupportedAndCancel(t *testing.T) {
	const total = 768 * 1024
	payload := make([]byte, total)
	for i := range payload {
		payload[i] = byte(i ^ 0x5A)
	}
	wantSum := sha256.Sum256(payload)

	// Server ignores Range and always returns 200 OK full body.
	srvNoRange := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprintf("%d", total))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srvNoRange.Close()

	destDir := t.TempDir()
	dialer := &mockSlotDialer{slots: []int{0, 1}}
	mgr := NewManager()

	if err := mgr.Start(context.Background(), srvNoRange.URL+"/archive.zip", destDir, dialer); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	deadline := time.Now().Add(10 * time.Second)
	var st State
	for time.Now().Before(deadline) {
		st = mgr.State()
		if st.Status == "completed" {
			break
		}
		if st.Status == "error" {
			t.Fatalf("fallback error: %s", st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.Status != "completed" {
		t.Fatalf("expected completed fallback, got %+v", st)
	}
	if st.UsedRange {
		t.Fatal("expected UsedRange == false for non-Range fallback")
	}
	gotBytes, err := os.ReadFile(filepath.Join(destDir, "archive.zip"))
	if err != nil {
		t.Fatalf("read fallback file: %v", err)
	}
	if sha256.Sum256(gotBytes) != wantSum {
		t.Fatal("fallback SHA256 mismatch")
	}

	// Cancel test on stalled response.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", "10485760")
			return
		}
		w.Header().Set("Content-Length", "10485760")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(make([]byte, 4096))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer slowSrv.Close()

	mgr2 := NewManager()
	if err := mgr2.Start(context.Background(), slowSrv.URL+"/slow.iso", t.TempDir(), dialer); err != nil {
		t.Fatalf("slow Start failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	mgr2.Cancel()
	time.Sleep(80 * time.Millisecond)
	st2 := mgr2.State()
	if st2.Active || st2.Status != "canceled" {
		t.Fatalf("expected canceled inactive state, got %+v", st2)
	}
}
