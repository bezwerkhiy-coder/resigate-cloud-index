package engine

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"resigate/core/internal/catalog"
)

const (
	coreLogFileName     = "resigate_core.log"
	coreLogPrevFileName = "resigate_core.prev.log"
	coreLogMaxBytes     = 512 * 1024 // 512 KiB per file (~1 MiB max total on disk)
)

// rollingCoreLogger writes sanitized ResiGate core logs to a size-capped rolling file pair
// so MIUI / Android system logcat spam never wipes VPN session diagnostics.
type rollingCoreLogger struct {
	mu       sync.Mutex
	dir      string
	path     string
	prevPath string
	maxBytes int64
	size     int64
	file     *os.File
	subURLs  []string
}

func newRollingCoreLogger(dir string, maxBytes int64, subs []catalog.UserSubscription) *rollingCoreLogger {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = coreLogMaxBytes
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil
	}
	cur := filepath.Join(dir, coreLogFileName)
	prev := filepath.Join(dir, coreLogPrevFileName)
	f, err := os.OpenFile(cur, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil
	}
	var sz int64
	if st, serr := f.Stat(); serr == nil {
		sz = st.Size()
	}
	l := &rollingCoreLogger{
		dir:      dir,
		path:     cur,
		prevPath: prev,
		maxBytes: maxBytes,
		size:     sz,
		file:     f,
	}
	l.SetSubscriptions(subs)
	return l
}

func (l *rollingCoreLogger) SetSubscriptions(subs []catalog.UserSubscription) {
	if l == nil {
		return
	}
	urls := make([]string, 0, len(subs))
	for _, s := range subs {
		if u := strings.TrimSpace(s.URL); u != "" {
			urls = append(urls, u)
		}
	}
	l.mu.Lock()
	l.subURLs = urls
	l.mu.Unlock()
}

func (l *rollingCoreLogger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func redactSubscriptionURLs(s string, subs []catalog.UserSubscription) string {
	if s == "" || len(subs) == 0 {
		return s
	}
	for _, sub := range subs {
		if u := strings.TrimSpace(sub.URL); u != "" {
			s = strings.ReplaceAll(s, u, "[SUBSCRIPTION_URL_REDACTED]")
		}
	}
	return s
}

func (l *rollingCoreLogger) sanitizeLocked(msg string) string {
	s := sanitizeDiagnosticText(msg)
	for _, u := range l.subURLs {
		s = strings.ReplaceAll(s, u, "[SUBSCRIPTION_URL_REDACTED]")
	}
	return s
}

func (l *rollingCoreLogger) AppendBanner(text string) {
	if l == nil {
		return
	}
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	l.writeRaw(ts + " " + text + "\n")
}

func (l *rollingCoreLogger) Append(entry LogLine) {
	if l == nil {
		return
	}
	ts := time.UnixMilli(entry.Timestamp)
	if entry.Timestamp <= 0 {
		ts = time.Now()
	}
	l.mu.Lock()
	clean := l.sanitizeLocked(entry.Message)
	clean = strings.ReplaceAll(clean, "\r", " ")
	clean = strings.ReplaceAll(clean, "\n", " | ")
	line := ts.Format("2006-01-02 15:04:05.000") + " [" + entry.Level + "][" + entry.Component + "] " + clean + "\n"
	l.writeLocked(line)
	l.mu.Unlock()
}

func (l *rollingCoreLogger) writeRaw(line string) {
	l.mu.Lock()
	l.writeLocked(line)
	l.mu.Unlock()
}

func (l *rollingCoreLogger) writeLocked(line string) {
	if l.file == nil || len(line) == 0 {
		return
	}
	if l.size > 0 && l.size+int64(len(line)) > l.maxBytes {
		_ = l.file.Close()
		l.file = nil
		_ = os.Remove(l.prevPath)
		_ = os.Rename(l.path, l.prevPath)
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return
		}
		l.file = f
		l.size = 0
	}
	if n, err := l.file.WriteString(line); err == nil {
		l.size += int64(n)
	}
}

func (l *rollingCoreLogger) ReadTailLines(maxLines int) []string {
	if l == nil || maxLines <= 0 {
		return nil
	}
	l.mu.Lock()
	prevPath := l.prevPath
	curPath := l.path
	l.mu.Unlock()

	var buf bytes.Buffer
	if b, err := os.ReadFile(prevPath); err == nil && len(b) > 0 {
		buf.Write(b)
		if b[len(b)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	if b, err := os.ReadFile(curPath); err == nil && len(b) > 0 {
		buf.Write(b)
	}
	if buf.Len() == 0 {
		return nil
	}
	rawLines := strings.Split(strings.TrimRight(buf.String(), "\r\n"), "\n")
	if len(rawLines) > maxLines {
		rawLines = rawLines[len(rawLines)-maxLines:]
	}
	return rawLines
}

func (l *rollingCoreLogger) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
	l.mu.Unlock()
}
