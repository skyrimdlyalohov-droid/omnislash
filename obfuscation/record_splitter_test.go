package obfuscation

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestSplitRecordWriterSplitsExactlyAtPivot(t *testing.T) {
	// The second record carries a victim request so both segments clear the
	// minimum-size guard; a bare trailing CRLF is deliberately degenerate.
	payload := []byte("GET /omnislash HTTP/1.1\r\nHost: x\r\n\r\nGET /victim HTTP/1.1\r\nHost: y\r\n\r\n")
	pivot := bytes.Index(payload, []byte("\r\n\r\n")) + 2
	writer := NewSplitRecordWriter(pivot, 1000)
	if got := writer.PhaseDelay(); got <= 0 || got > 500*time.Millisecond {
		t.Fatalf("PhaseDelay = %s", got)
	}

	client, server := net.Pipe()
	errCh := make(chan error, 1)
	go func() { errCh <- writer.WriteTo(client, payload) }()

	first := make([]byte, 128)
	n, err := server.Read(first)
	if err != nil {
		t.Fatalf("first read: %v", err)
	}
	if n != pivot {
		t.Fatalf("first write = %d bytes, want pivot %d", n, pivot)
	}
	if !bytes.Equal(first[:n], payload[:pivot]) {
		t.Fatalf("first chunk = %q, want %q", first[:n], payload[:pivot])
	}
	second := make([]byte, 128)
	n, err = server.Read(second)
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if !bytes.Equal(second[:n], payload[pivot:]) {
		t.Fatalf("second chunk = %q, want %q", second[:n], payload[pivot:])
	}
	if err := <-errCh; err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	client.Close()
	server.Close()
}

func TestSplitRecordWriterRejectsBadPivot(t *testing.T) {
	writer := NewSplitRecordWriter(0, 0)
	if err := writer.WriteTo(&captureConn{}, []byte("abc")); err == nil {
		t.Fatal("pivot 0 was accepted")
	}
	writer = NewSplitRecordWriter(9, 0)
	if err := writer.WriteTo(&captureConn{}, []byte("abc")); err == nil {
		t.Fatal("out-of-range pivot was accepted")
	}
}

func TestSplitRecordWriterRejectsDegenerateSegments(t *testing.T) {
	payload := []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\nabcdefghijklmnop")
	pivot := len(payload) / 2
	cases := []struct {
		name    string
		writer  *SplitRecordWriter
		payload []byte
	}{
		{"pivot in first byte", NewSplitRecordWriter(1, 0), payload},
		{"one-byte tail", NewSplitRecordWriter(len(payload)-1, 0), payload},
		{"payload too short", NewSplitRecordWriter(2, 0), []byte("abc")},
		{"minimum above half", &SplitRecordWriter{Pivot: NewDesyncPivot(pivot), MinSegmentBytes: len(payload)}, payload},
		{"max segments one", &SplitRecordWriter{Pivot: NewDesyncPivot(pivot), MaxSegments: 1}, payload},
		{"max segments three", &SplitRecordWriter{Pivot: NewDesyncPivot(pivot), MaxSegments: 3}, payload},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &captureConn{}
			if err := tc.writer.WriteTo(conn, tc.payload); err == nil {
				t.Fatal("degenerate split was accepted")
			}
			if conn.buf.Len() != 0 {
				t.Fatalf("writer emitted %d bytes before rejecting the split", conn.buf.Len())
			}
		})
	}
}

func TestSplitRecordWriterPhaseDelayIsDeterministic(t *testing.T) {
	first := NewSplitRecordWriter(DefaultMinSplitSegmentBytes, 1000)
	second := NewSplitRecordWriter(DefaultMinSplitSegmentBytes, 1000)
	if first.PhaseDelay() != second.PhaseDelay() {
		t.Fatalf("same omega produced different delays: %s vs %s", first.PhaseDelay(), second.PhaseDelay())
	}
	explicit := NewSplitRecordWriter(DefaultMinSplitSegmentBytes, 1000)
	explicit.Delay = 7 * time.Millisecond
	if got := explicit.PhaseDelay(); got != 7*time.Millisecond {
		t.Fatalf("explicit delay = %s, want 7ms", got)
	}
}

func TestH2WindowPacerEmitsDataAndWindowUpdate(t *testing.T) {
	conn := &captureConn{}
	pacer := &H2WindowPacer{StreamID: 3, FrameSize: 16, WindowStep: 1024}
	if err := pacer.WriteTo(conn, bytes.Repeat([]byte("x"), 40)); err != nil {
		t.Fatal(err)
	}
	if !conn.noDelay {
		t.Fatal("H2WindowPacer did not enable TCP_NODELAY")
	}
	frames := parseFrames(t, conn.buf.Bytes())
	if len(frames) != 5 {
		t.Fatalf("frame count = %d, want 5", len(frames))
	}
	wantTypes := []byte{0x0, 0x8, 0x0, 0x8, 0x0}
	wantFlags := []byte{0x0, 0x0, 0x0, 0x0, 0x1}
	for i, frame := range frames {
		if frame.typ != wantTypes[i] || frame.flags != wantFlags[i] {
			t.Fatalf("frame %d = type %#x flags %#x, want %#x/%#x", i, frame.typ, frame.flags, wantTypes[i], wantFlags[i])
		}
		if frame.stream != 3 {
			t.Fatalf("frame %d stream = %d, want 3", i, frame.stream)
		}
	}
	if len(frames[0].payload) != 16 || len(frames[2].payload) != 16 || len(frames[4].payload) != 8 {
		t.Fatalf("DATA sizes = %d/%d/%d, want 16/16/8", len(frames[0].payload), len(frames[2].payload), len(frames[4].payload))
	}
}

type h2FrameView struct {
	typ, flags byte
	stream     uint32
	payload    []byte
}

func parseFrames(t *testing.T, raw []byte) []h2FrameView {
	t.Helper()
	var frames []h2FrameView
	for len(raw) >= 9 {
		length := int(raw[0])<<16 | int(raw[1])<<8 | int(raw[2])
		if len(raw) < 9+length {
			t.Fatalf("truncated frame payload: have %d want %d", len(raw)-9, length)
		}
		frames = append(frames, h2FrameView{
			typ:     raw[3],
			flags:   raw[4],
			stream:  uint32(raw[5])<<24 | uint32(raw[6])<<16 | uint32(raw[7])<<8 | uint32(raw[8]),
			payload: append([]byte(nil), raw[9:9+length]...),
		})
		raw = raw[9+length:]
	}
	if len(raw) != 0 {
		t.Fatalf("%d trailing bytes after frame parse", len(raw))
	}
	return frames
}

type captureConn struct {
	buf     bytes.Buffer
	noDelay bool
}

func (c *captureConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureConn) Write(p []byte) (int, error)      { return c.buf.Write(p) }
func (c *captureConn) Close() error                     { return nil }
func (c *captureConn) LocalAddr() net.Addr              { return dummyAddr{} }
func (c *captureConn) RemoteAddr() net.Addr             { return dummyAddr{} }
func (c *captureConn) SetDeadline(time.Time) error      { return nil }
func (c *captureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureConn) SetWriteDeadline(time.Time) error { return nil }
func (c *captureConn) SetNoDelay(bool) error            { c.noDelay = true; return nil }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "capture" }
func (dummyAddr) String() string  { return "capture" }
