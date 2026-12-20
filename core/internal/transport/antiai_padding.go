package transport

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

const (
	antiAIMaxOverheadPct = 30 // Hard cap: overhead never exceeds 30% of transmitted real payload bytes.
	antiAIFrameData      = 0x00
	antiAIFrameChaff     = 0x01
)

var antiAIBuckets = [...]int{64, 128, 256, 512, 1024}

// AntiAIPaddingMachine implements a pure-Go state machine for packet-size / timing normalization
// (zero CGO dependencies), bounded strictly to <=30% overhead and auto-suspended when powerIdle=true.
type AntiAIPaddingMachine struct {
	enabled   atomic.Bool
	powerIdle atomic.Bool
	realBytes atomic.Uint64
	padBytes  atomic.Uint64
}

func NewAntiAIPaddingMachine(enabled bool) *AntiAIPaddingMachine {
	m := &AntiAIPaddingMachine{}
	m.enabled.Store(enabled)
	return m
}

func (m *AntiAIPaddingMachine) SetEnabled(enabled bool) {
	if m != nil {
		m.enabled.Store(enabled)
	}
}

func (m *AntiAIPaddingMachine) SetIdle(idle bool) {
	if m != nil {
		m.powerIdle.Store(idle)
	}
}

func (m *AntiAIPaddingMachine) Active() bool {
	return m != nil && m.enabled.Load() && !m.powerIdle.Load()
}

func (m *AntiAIPaddingMachine) Stats() (realBytes, padBytes uint64) {
	if m == nil {
		return 0, 0
	}
	return m.realBytes.Load(), m.padBytes.Load()
}

// ComputePaddingBytes picks deterministic/jittered bucket alignment padding without breaking the 30% cap.
func (m *AntiAIPaddingMachine) ComputePaddingBytes(payloadLen int) int {
	if payloadLen <= 0 || m == nil {
		return 0
	}
	realTot := m.realBytes.Add(uint64(payloadLen))
	if !m.Active() {
		return 0
	}
	padTot := m.padBytes.Load()
	budget := (realTot * antiAIMaxOverheadPct) / 100
	if padTot >= budget {
		return 0
	}
	avail := int(budget - padTot)
	target := payloadLen
	for _, b := range antiAIBuckets {
		if b >= payloadLen {
			target = b
			break
		}
	}
	want := target - payloadLen
	if want <= 0 {
		return 0
	}
	if want > avail {
		want = avail
	}
	if want > 512 {
		want = 512
	}
	m.padBytes.Add(uint64(want))
	return want
}

// AntiAIPaddedConn wraps a reliable stream conn with bounded length/padding framing [kind(1B) | dataLen(2B) | padLen(2B) | data | randPad].
type AntiAIPaddedConn struct {
	net.Conn
	machine *AntiAIPaddingMachine
	rmu     sync.Mutex
	wmu     sync.Mutex
	pending []byte
}

func NewAntiAIPaddedConn(conn net.Conn, m *AntiAIPaddingMachine) *AntiAIPaddedConn {
	return &AntiAIPaddedConn{Conn: conn, machine: m}
}

func (c *AntiAIPaddedConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()

	written := 0
	for len(p) > 0 {
		chunk := len(p)
		if chunk > 16384 {
			chunk = 16384
		}
		padLen := 0
		if c.machine != nil {
			padLen = c.machine.ComputePaddingBytes(chunk)
		}
		frame := make([]byte, 5+chunk+padLen)
		frame[0] = antiAIFrameData
		binary.BigEndian.PutUint16(frame[1:3], uint16(chunk))
		binary.BigEndian.PutUint16(frame[3:5], uint16(padLen))
		copy(frame[5:5+chunk], p[:chunk])
		if padLen > 0 {
			_, _ = rand.Read(frame[5+chunk:])
		}
		if _, err := c.Conn.Write(frame); err != nil {
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}

func (c *AntiAIPaddedConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pending) == 0 {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		kind := hdr[0]
		dLen := int(binary.BigEndian.Uint16(hdr[1:3]))
		pLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if dLen > 65535 || pLen > 65535 {
			return 0, errors.New("anti-ai invalid frame len")
		}
		payload := make([]byte, dLen+pLen)
		if len(payload) > 0 {
			if _, err := io.ReadFull(c.Conn, payload); err != nil {
				return 0, err
			}
		}
		if kind == antiAIFrameChaff || dLen == 0 {
			continue
		}
		c.pending = payload[:dLen]
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// BurstReshapeConn breaks directional burst fingerprints on compatible custom bridges (CloudRelay/WebTunnel)
// by emitting a bounded micro-chaff frame (60–100 B, capped <=12% overhead) after consecutive large outbound writes.
type BurstReshapeConn struct {
	*AntiAIPaddedConn
	mu          sync.Mutex
	burstWrites int
	totalReal   uint64
	totalChaff  uint64
}

// NewBurstReshapeConn wraps conn with BurstReshape framing gated by m.Active().
func NewBurstReshapeConn(conn net.Conn, m *AntiAIPaddingMachine) *BurstReshapeConn {
	return &BurstReshapeConn{
		AntiAIPaddedConn: NewAntiAIPaddedConn(conn, m),
	}
}

// Write forwards payload and injects a lightweight 60–100 B counter-cluster frame every 3 consecutive large bursts.
func (c *BurstReshapeConn) Write(p []byte) (int, error) {
	n, err := c.AntiAIPaddedConn.Write(p)
	if err != nil || n <= 0 || c.machine == nil || !c.machine.Active() {
		return n, err
	}
	c.mu.Lock()
	c.totalReal += uint64(n)
	needChaff := false
	if n >= 512 {
		c.burstWrites++
		if c.burstWrites >= 3 {
			c.burstWrites = 0
			// Enforce <=12% total burst-reshape overhead budget.
			if (c.totalChaff+100)*100 <= c.totalReal*12 {
				needChaff = true
			}
		}
	} else {
		c.burstWrites = 0
	}
	c.mu.Unlock()

	if needChaff {
		var rnd [1]byte
		_, _ = rand.Read(rnd[:])
		chaffLen := 60 + int(rnd[0]%41) // 60..100 B (ack/nudge cluster breaker)
		frame := make([]byte, 5+chaffLen)
		frame[0] = antiAIFrameChaff
		binary.BigEndian.PutUint16(frame[1:3], 0)
		binary.BigEndian.PutUint16(frame[3:5], uint16(chaffLen))
		_, _ = rand.Read(frame[5:])
		c.wmu.Lock()
		_, cerr := c.Conn.Write(frame)
		c.wmu.Unlock()
		if cerr == nil {
			c.mu.Lock()
			c.totalChaff += uint64(chaffLen)
			c.mu.Unlock()
			c.machine.padBytes.Add(uint64(chaffLen))
		}
	}
	return n, nil
}
