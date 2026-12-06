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

const (
	// DefaultMinSplitSegmentBytes rejects a pivot that would put only a CRLF or
	// a single byte in the second record. Such a split adds TCP/TLS overhead and
	// false timeouts without giving either parser a distinct view.
	DefaultMinSplitSegmentBytes = 16
	// DefaultMaxSplitSegments is the deliberate two-record contract: one write
	// up to the pivot, one after the resonant hold. No hidden fan-out is added.
	DefaultMaxSplitSegments = 2
)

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
	// Cork enables TCP_CORK/TCP_NOPUSH best-effort coalescing (Linux). When
	// true the writer corks around the write window and uncorks before the
	// delayed second segment; unsupported platforms return an explicit error.
	Cork bool
	// MinSegmentBytes overrides DefaultMinSplitSegmentBytes. Values <= 0 use
	// the default; a larger value tightens the guard.
	MinSegmentBytes int
	// MaxSegments overrides DefaultMaxSplitSegments. The two-write contract is
	// fixed, so any value other than 2 is rejected instead of silently ignored.
	MaxSegments int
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
	n := len(payload)
	pivot := w.Pivot.Index
	if pivot <= 0 || pivot >= n {
		return fmt.Errorf("obfuscation: desync pivot %d outside payload of %d bytes", pivot, n)
	}

	minSegment := w.MinSegmentBytes
	if minSegment <= 0 {
		minSegment = DefaultMinSplitSegmentBytes
	}
	maxSegments := w.MaxSegments
	if maxSegments <= 0 {
		maxSegments = DefaultMaxSplitSegments
	}
	if maxSegments != DefaultMaxSplitSegments {
		return fmt.Errorf("obfuscation: split writer supports exactly %d segments, got %d",
			DefaultMaxSplitSegments, maxSegments)
	}
	if minSegment > n/2 {
		return fmt.Errorf("obfuscation: payload of %d bytes cannot form two segments of at least %d bytes",
			n, minSegment)
	}
	if pivot < minSegment || n-pivot < minSegment {
		return fmt.Errorf("obfuscation: pivot %d leaves a segment below %d bytes in %d-byte payload",
			pivot, minSegment, n)
	}

	if w.NoDelay {
		setNoDelay(conn, true)
	}
	if w.Cork {
		if err := setCorkConn(conn, true); err != nil {
			return err
		}
		defer func() { _ = setCorkConn(conn, false) }()
	}
	if err := writeAll(conn, payload[:pivot]); err != nil {
		return err
	}
	if w.Cork {
		// Release first segment before timed split so boundary remains explicit.
		_ = setCorkConn(conn, false)
	}
	if delay := w.PhaseDelay(); delay > 0 {
		time.Sleep(delay)
	}
	if w.Cork {
		// Re-cork second segment write window (no-op for platforms without cork).
		_ = setCorkConn(conn, true)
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
	if size > maxH2FramePayload {
		size = maxH2FramePayload
	}
	step := p.WindowStep
	if step == 0 {
		step = 1 << 15
	}
	update := make([]byte, 4)
	binary.BigEndian.PutUint32(update, step&0x7fffffff)

	setNoDelay(conn, true)
	for len(data) > size {
		frame, err := H2Frame(frameData, 0, p.StreamID, data[:size])
		if err != nil {
			return err
		}
		if err := writeAll(conn, frame); err != nil {
			return err
		}
		frame, err = H2Frame(frameWindowUpdate, 0, p.StreamID, update)
		if err != nil {
			return err
		}
		if err := writeAll(conn, frame); err != nil {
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
	frame, err := H2Frame(frameData, flagEndStream, p.StreamID, data)
	if err != nil {
		return err
	}
	return writeAll(conn, frame)
}

// WriteCoalesced writes payload as one corked/coalesced window when supported.
// It fails closed on platforms where TCP_CORK is unavailable.
func WriteCoalesced(conn net.Conn, payload []byte) error {
	if conn == nil {
		return fmt.Errorf("obfuscation: nil conn")
	}
	if err := setCorkConn(conn, true); err != nil {
		return err
	}
	defer func() { _ = setCorkConn(conn, false) }()
	if err := writeAll(conn, payload); err != nil {
		return err
	}
	return setCorkConn(conn, false)
}
