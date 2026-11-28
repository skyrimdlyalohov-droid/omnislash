package obfuscation

import (
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// This file turns a byte-exact request into a sequence of transport records.
// A CL/TE disagreement only fires if the balancer has decided the route before
// the second record arrives, so the split is placed at the parser pivot and the
// second write is held until the anti-phase of the buffer reset.

// DesyncPivot marks the byte offset where the second record starts. It is the
// boundary between the Content-Length view and the Transfer-Encoding view, or
// a point inside a chunk where the two parsers disagree.
type DesyncPivot struct {
	Index int
	Label string
}

// NewDesyncPivot builds a pivot from a byte offset.
func NewDesyncPivot(index int) DesyncPivot {
	return DesyncPivot{Index: index}
}

// SplitRecordWriter performs two separate net.Conn.Write calls with TCP_NODELAY
// enabled, so each half can land in its own TCP segment (and, on a TLS socket,
// its own TLS record). It never copies or rewrites the payload.
type SplitRecordWriter struct {
	Pivot   DesyncPivot
	Omega   float64 // dominant Koopman reset frequency in rad/s
	Delay   time.Duration
	NoDelay bool
}

// NewSplitRecordWriter builds a writer with TCP_NODELAY enabled by default and
// a phase delay derived from the dominant Koopman frequency.
func NewSplitRecordWriter(index int, omega float64) *SplitRecordWriter {
	return &SplitRecordWriter{Pivot: NewDesyncPivot(index), Omega: omega, NoDelay: true}
}

// PhaseDelay is the anti-phase hold before the second record. An explicit Delay
// overrides the frequency-derived value, which lets a caller pass the already
// clamped KoopmanDMD.AntiPhaseOffset.
func (w *SplitRecordWriter) PhaseDelay() time.Duration {
	if w == nil {
		return 0
	}
	if w.Delay > 0 {
		return w.Delay
	}
	return PhaseDelay(w.Omega)
}

// WriteTo writes payload[:pivot] and payload[pivot:] as two independent writes.
func (w *SplitRecordWriter) WriteTo(conn net.Conn, payload []byte) error {
	if w == nil || conn == nil {
		return fmt.Errorf("obfuscation: split writer needs a connection")
	}
	pivot := w.Pivot.Index
	if pivot <= 0 || pivot >= len(payload) {
		return fmt.Errorf("obfuscation: desync pivot %d outside payload of %d bytes", pivot, len(payload))
	}
	if w.NoDelay {
		setNoDelay(conn, true)
	}
	if err := writeAll(conn, payload[:pivot]); err != nil {
		return err
	}
	if delay := w.PhaseDelay(); delay > 0 {
		time.Sleep(delay)
	}
	return writeAll(conn, payload[pivot:])
}

type noDelayConn interface {
	SetNoDelay(noDelay bool) error
}

func setNoDelay(conn net.Conn, enabled bool) {
	if c, ok := conn.(noDelayConn); ok {
		_ = c.SetNoDelay(enabled)
	}
}

func writeAll(conn net.Conn, segment []byte) error {
	for len(segment) > 0 {
		n, err := conn.Write(segment)
		if n > 0 {
			segment = segment[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("obfuscation: zero-byte write on split record")
		}
	}
	return nil
}

// H2WindowPacer emits managed DATA frames on one HTTP/2 stream and sends a
// WINDOW_UPDATE after each non-final frame. The final DATA frame carries
// END_STREAM only after the resonant hold, so an H2->HTTP/1.1 converter is still
// waiting for the closing frame at the buffer reset phase.
type H2WindowPacer struct {
	StreamID   uint32
	FrameSize  int
	WindowStep uint32
	Omega      float64
	Delay      time.Duration
}

// WriteTo writes the DATA/WINDOW_UPDATE sequence. It assumes the caller has
// already negotiated ALPN "h2" and opened StreamID; no HPACK state is invented.
func (p *H2WindowPacer) WriteTo(conn net.Conn, data []byte) error {
	if p == nil || conn == nil {
		return fmt.Errorf("obfuscation: h2 pacer needs a connection")
	}
	if p.StreamID == 0 {
		return fmt.Errorf("obfuscation: h2 stream id must be non-zero")
	}
	size := p.FrameSize
	if size <= 0 {
		size = 1 << 14
	}
	if size > (1<<24)-1 {
		size = (1 << 24) - 1
	}
	step := p.WindowStep
	if step == 0 {
		step = 1 << 15
	}
	setNoDelay(conn, true)
	for len(data) > size {
		if err := writeAll(conn, h2Frame(0x0, 0, p.StreamID, data[:size])); err != nil {
			return err
		}
		if err := writeAll(conn, h2WindowUpdate(p.StreamID, step)); err != nil {
			return err
		}
		data = data[size:]
	}
	delay := p.Delay
	if delay <= 0 {
		delay = PhaseDelay(p.Omega)
	}
	if delay > 0 {
		time.Sleep(delay)
	}
	return writeAll(conn, h2Frame(0x0, 0x1, p.StreamID, data))
}

func h2Frame(frameType, flags byte, stream uint32, payload []byte) []byte {
	out := make([]byte, 9+len(payload))
	length := uint32(len(payload))
	out[0] = byte(length >> 16)
	out[1] = byte(length >> 8)
	out[2] = byte(length)
	out[3] = frameType
	out[4] = flags
	binary.BigEndian.PutUint32(out[5:9], stream&0x7fffffff)
	copy(out[9:], payload)
	return out
}

func h2WindowUpdate(stream uint32, increment uint32) []byte {
	payload := make([]byte, 4)
	binary.BigEndian.PutUint32(payload, increment&0x7fffffff)
	return h2Frame(0x8, 0, stream, payload)
}
