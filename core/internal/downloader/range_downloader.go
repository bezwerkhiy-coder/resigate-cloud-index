package downloader

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SlotDialer abstracts Pool slot dialing so RangeDownloader remains clean and unit-testable.
type SlotDialer interface {
	OrderedSlotsForDownload() []int
	DialSlot(ctx context.Context, slotIdx int, network, addr string) (net.Conn, error)
}

// SlotBulkTracker is optionally implemented by Pool so parallel Range workers automatically
// mark their occupied slots as bulk (keeping Telegram/Instagram/calls isolated onto clean low-RTT slots).
type SlotBulkTracker interface {
	MarkSlotBulk(slotIdx int, active bool)
}

// State reports real-time multi-slot download progress to Android UI.
type State struct {
	Active          bool    `json:"active"`
	URL             string  `json:"url"`
	FileName        string  `json:"fileName"`
	SavePath        string  `json:"savePath"`
	TotalBytes      int64   `json:"totalBytes"`
	DownloadedBytes int64   `json:"downloadedBytes"`
	Progress        float64 `json:"progress"`
	SpeedBps        int64   `json:"speedBps"`
	ActiveSlots     int     `json:"activeSlots"`
	UsedRange       bool    `json:"usedRange"`
	Status          string  `json:"status"` // idle | probing | downloading | completed | canceled | error
	Error           string  `json:"error,omitempty"`
}

// Manager runs at most one concurrent multi-slot HTTP(S) Range download across healthy pool slots.
type Manager struct {
	mu     sync.Mutex
	state  State
	cancel context.CancelFunc
	gen    uint64
}

func NewManager() *Manager {
	return &Manager{state: State{Status: "idle"}}
}

func (m *Manager) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

func (m *Manager) Cancel() {
	m.mu.Lock()
	cancel := m.cancel
	m.gen++
	if m.state.Active {
		m.state.Active = false
		m.state.Status = "canceled"
	}
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Start launches a multi-slot Range download (fallback to single stream if Range unsupported).
func (m *Manager) Start(parentCtx context.Context, rawURL, destDir string, dialer SlotDialer) error {
	cleanURL := strings.TrimSpace(rawURL)
	parsed, err := url.Parse(cleanURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("некорректная ссылка (ожидается http:// или https://)")
	}
	if destDir == "" {
		return errors.New("не указана папка для сохранения")
	}
	if dialer == nil {
		return errors.New("пул VPN не инициализирован")
	}

	m.Cancel()
	ctx, cancel := context.WithCancel(parentCtx)

	fileName := path.Base(parsed.Path)
	if fileName == "" || fileName == "/" || fileName == "." {
		fileName = fmt.Sprintf("resigate_dl_%d.bin", time.Now().Unix())
	}
	fileName = strings.ReplaceAll(fileName, "..", "_")
	savePath := filepath.Join(destDir, fileName)

	m.mu.Lock()
	m.gen++
	myGen := m.gen
	m.cancel = cancel
	m.state = State{
		Active:   true,
		URL:      cleanURL,
		FileName: fileName,
		SavePath: savePath,
		Status:   "probing",
	}
	m.mu.Unlock()

	go m.runDownload(ctx, myGen, cleanURL, savePath, dialer)
	return nil
}

func (m *Manager) runDownload(ctx context.Context, gen uint64, rawURL, savePath string, dialer SlotDialer) {
	defer func() {
		m.mu.Lock()
		if m.gen == gen && m.state.Active {
			m.state.Active = false
		}
		m.mu.Unlock()
	}()

	slots := dialer.OrderedSlotsForDownload()
	if len(slots) == 0 {
		m.fail(gen, "нет активных слотов VPN для загрузки")
		return
	}

	// Probe HEAD first across fastest slot to detect Content-Length and Accept-Ranges.
	probeClient, probeTr := makeSlotHTTPClient(dialer, slots[0], 10*time.Second)
	defer probeTr.CloseIdleConnections()
	var totalBytes int64
	var supportsRange bool

	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, rawURL, nil)
	if err == nil {
		if resp, herr := probeClient.Do(headReq); herr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if resp.ContentLength > 0 {
					totalBytes = resp.ContentLength
				}
				supportsRange = strings.Contains(strings.ToLower(resp.Header.Get("Accept-Ranges")), "bytes")
			}
		}
	}
	if !supportsRange || totalBytes <= 0 {
		// Probe Range: bytes=0-0 (many CDNs omit Accept-Ranges on HEAD but honor 206 Partial Content).
		rReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		rReq.Header.Set("Range", "bytes=0-0")
		if resp, rerr := probeClient.Do(rReq); rerr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusPartialContent {
				supportsRange = true
				if cr := resp.Header.Get("Content-Range"); cr != "" {
					if idx := strings.LastIndex(cr, "/"); idx > 0 {
						if n, perr := strconv.ParseInt(strings.TrimSpace(cr[idx+1:]), 10, 64); perr == nil && n > 0 {
							totalBytes = n
						}
					}
				}
			} else if totalBytes <= 0 && resp.ContentLength > 0 {
				totalBytes = resp.ContentLength
			}
		}
	}

	if ctx.Err() != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(savePath), 0o755)
	tmpPath := savePath + ".part"
	_ = os.Remove(tmpPath)

	workerCount := len(slots)
	if workerCount >= 3 {
		// Reserve the last (lowest-RTT interactive) slot when >=3 slots exist so downloads never freeze messengers/calls.
		workerCount--
	}
	if workerCount > 5 {
		workerCount = 5
	}
	if !supportsRange || totalBytes < 512*1024 || workerCount < 2 {
		m.downloadSingleStream(ctx, gen, rawURL, tmpPath, savePath, totalBytes, dialer, slots)
		return
	}

	// Parallel Multi-Slot Range Download across 2..6 pool slots!
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o644)
	if err != nil {
		m.fail(gen, err.Error())
		return
	}
	if err := f.Truncate(totalBytes); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		m.fail(gen, err.Error())
		return
	}

	chunkSize := int64(1024 * 1024) // 1 MB default
	if totalBytes < 4*1024*1024 {
		chunkSize = 512 * 1024
	} else if totalBytes > 128*1024*1024 {
		chunkSize = 2 * 1024 * 1024
	}

	type byteRange struct {
		start int64
		end   int64
	}
	var ranges []byteRange
	for off := int64(0); off < totalBytes; off += chunkSize {
		end := off + chunkSize - 1
		if end >= totalBytes {
			end = totalBytes - 1
		}
		ranges = append(ranges, byteRange{start: off, end: end})
	}

	chunkCh := make(chan byteRange, len(ranges))
	for _, r := range ranges {
		chunkCh <- r
	}

	var downloaded atomic.Int64
	var completedChunks atomic.Int64
	var firstErr error
	var errOnce sync.Once
	totalChunks := int64(len(ranges))

	dlCtx, dlCancel := context.WithCancel(ctx)
	defer dlCancel()

	m.mu.Lock()
	if m.gen == gen {
		m.state.TotalBytes = totalBytes
		m.state.UsedRange = true
		m.state.ActiveSlots = workerCount
		m.state.Status = "downloading"
	}
	m.mu.Unlock()

	speedStop := make(chan struct{})
	go m.trackSpeedLoop(gen, &downloaded, totalBytes, speedStop)

	bulkTracker, _ := dialer.(SlotBulkTracker)
	var wg sync.WaitGroup
	var failMu sync.Mutex
	var retries int
	for w := 0; w < workerCount; w++ {
		slotIdx := slots[w]
		wg.Add(1)
		go func(sIdx int) {
			defer wg.Done()
			if bulkTracker != nil {
				bulkTracker.MarkSlotBulk(sIdx, true)
				defer bulkTracker.MarkSlotBulk(sIdx, false)
			}
			cli, tr := makeSlotHTTPClient(dialer, sIdx, 20*time.Second)
			defer tr.CloseIdleConnections()
			buf := make([]byte, 64*1024)
			for {
				var r byteRange
				select {
				case <-dlCtx.Done():
					return
				case ch, ok := <-chunkCh:
					if !ok {
						return
					}
					r = ch
				}
				if err := fetchChunkToFile(dlCtx, cli, rawURL, f, r.start, r.end, buf, &downloaded); err != nil {
					if dlCtx.Err() != nil {
						return
					}
					failMu.Lock()
					retries++
					tooMany := retries > len(ranges)*2
					failMu.Unlock()
					if tooMany {
						errOnce.Do(func() {
							firstErr = err
							dlCancel()
						})
						return
					}
					// Requeue chunk for a healthy sibling slot to absorb!
					select {
					case chunkCh <- r:
					case <-dlCtx.Done():
					}
					continue
				}
				if completedChunks.Add(1) >= totalChunks {
					close(chunkCh)
					return
				}
			}
		}(slotIdx)
	}
	wg.Wait()
	close(speedStop)
	_ = f.Close()

	if dlCtx.Err() != nil && firstErr == nil {
		_ = os.Remove(tmpPath)
		return
	}
	if firstErr != nil {
		_ = os.Remove(tmpPath)
		m.fail(gen, firstErr.Error())
		return
	}
	if err := os.Rename(tmpPath, savePath); err != nil {
		m.fail(gen, err.Error())
		return
	}
	m.complete(gen, totalBytes)
}

func fetchChunkToFile(ctx context.Context, cli *http.Client, rawURL string, f *os.File, start, end int64, buf []byte, counter *atomic.Int64) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	resp, err := cli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var written int64
	want := end - start + 1
	for written < want {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			toWrite := int64(n)
			if written+toWrite > want {
				toWrite = want - written
			}
			if _, werr := f.WriteAt(buf[:toWrite], start+written); werr != nil {
				return werr
			}
			written += toWrite
			counter.Add(toWrite)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && written >= want {
				return nil
			}
			if written >= want {
				return nil
			}
			return rerr
		}
	}
	return nil
}

func (m *Manager) downloadSingleStream(ctx context.Context, gen uint64, rawURL, tmpPath, savePath string, knownTotal int64, dialer SlotDialer, slots []int) {
	if bulkTracker, ok := dialer.(SlotBulkTracker); ok {
		bulkTracker.MarkSlotBulk(slots[0], true)
		defer bulkTracker.MarkSlotBulk(slots[0], false)
	}
	cli, tr := makeSlotHTTPClient(dialer, slots[0], 30*time.Second)
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		m.fail(gen, err.Error())
		return
	}
	resp, err := cli.Do(req)
	if err != nil {
		m.fail(gen, err.Error())
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		m.fail(gen, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}
	if knownTotal <= 0 && resp.ContentLength > 0 {
		knownTotal = resp.ContentLength
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		m.fail(gen, err.Error())
		return
	}
	var downloaded atomic.Int64
	m.mu.Lock()
	if m.gen == gen {
		m.state.TotalBytes = knownTotal
		m.state.UsedRange = false
		m.state.ActiveSlots = 1
		m.state.Status = "downloading"
	}
	m.mu.Unlock()

	speedStop := make(chan struct{})
	go m.trackSpeedLoop(gen, &downloaded, knownTotal, speedStop)

	buf := make([]byte, 64*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				close(speedStop)
				_ = f.Close()
				_ = os.Remove(tmpPath)
				m.fail(gen, werr.Error())
				return
			}
			downloaded.Add(int64(n))
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			close(speedStop)
			_ = f.Close()
			_ = os.Remove(tmpPath)
			m.fail(gen, rerr.Error())
			return
		}
	}
	close(speedStop)
	_ = f.Close()
	if err := os.Rename(tmpPath, savePath); err != nil {
		m.fail(gen, err.Error())
		return
	}
	m.complete(gen, downloaded.Load())
}

func (m *Manager) trackSpeedLoop(gen uint64, counter *atomic.Int64, total int64, stop <-chan struct{}) {
	tk := time.NewTicker(500 * time.Millisecond)
	defer tk.Stop()
	var prev int64
	for {
		select {
		case <-stop:
			return
		case <-tk.C:
			cur := counter.Load()
			bps := (cur - prev) * 2
			if bps < 0 {
				bps = 0
			}
			prev = cur
			prog := 0.0
			if total > 0 {
				prog = float64(cur) / float64(total)
				if prog > 1.0 {
					prog = 1.0
				}
			}
			m.mu.Lock()
			if m.gen == gen {
				m.state.DownloadedBytes = cur
				m.state.SpeedBps = bps
				m.state.Progress = prog
			}
			m.mu.Unlock()
		}
	}
}

func (m *Manager) fail(gen uint64, msg string) {
	m.mu.Lock()
	if m.gen == gen {
		m.state.Active = false
		m.state.Status = "error"
		m.state.Error = msg
	}
	m.mu.Unlock()
}

func (m *Manager) complete(gen uint64, total int64) {
	m.mu.Lock()
	if m.gen == gen {
		m.state.Active = false
		m.state.Status = "completed"
		m.state.DownloadedBytes = total
		if m.state.TotalBytes <= 0 {
			m.state.TotalBytes = total
		}
		m.state.Progress = 1.0
		m.state.SpeedBps = 0
	}
	m.mu.Unlock()
}

func makeSlotHTTPClient(dialer SlotDialer, slotIdx int, timeout time.Duration) (*http.Client, *http.Transport) {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialSlot(ctx, slotIdx, network, addr)
		},
		DisableKeepAlives:   false,
		MaxIdleConnsPerHost: 2,
		TLSHandshakeTimeout: 6 * time.Second,
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}, tr
}
