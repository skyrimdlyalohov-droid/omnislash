package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type binaryH2Source struct{}

func (binaryH2Source) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		go func() { _, _ = io.Copy(io.Discard, server) }()
		w := http2.NewFramer(server, nil)
		_ = w.WriteSettings()
		var hb bytes.Buffer
		enc := hpack.NewEncoder(&hb)
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
		_ = w.WriteHeaders(http2.HeadersFrameParam{
			StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true,
		})
		_ = w.WriteData(1, true, []byte("queued-victim"))
	}()
	return client, nil
}

func TestH2BinarySmuggleProbeRecordsExactFramesAndConfirmsMarker(t *testing.T) {
	p := &H2BinarySmuggleProbe{
		Modes:           []string{"h2.cl"},
		Authority:       "lab.test",
		Path:            "/admin",
		DeclaredLength:  0,
		SmuggledBody:    "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
		SuccessContains: "queued-victim",
		AllowPlain:      true,
		Idle:            time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"}, binaryH2Source{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "h2_binary_smuggle_confirmed" && f.Confidence == ConfidenceHigh {
			found = true
		}
	}
	if !found {
		t.Fatalf("no confirmation finding: %+v", res.Findings)
	}
	if len(res.Exchanges) == 0 || !strings.HasPrefix(res.Exchanges[0].Raw, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
		t.Fatalf("raw exchange does not contain the client preface: %+v", res.Exchanges)
	}
	if res.RawPair == nil || !bytes.Equal([]byte(res.RawPair.Mutated), []byte(res.Exchanges[0].Raw)) {
		t.Fatalf("RawPair is not byte-identical to the wire exchange: %+v", res.RawPair)
	}
	if len(res.Responses) != 1 || res.Responses[0].Version != "HTTP/2" || res.Responses[0].Status != 200 {
		t.Fatalf("responses = %+v", res.Responses)
	}
}

func TestH2BinarySmuggleProbeEnumeratesModes(t *testing.T) {
	p := &H2BinarySmuggleProbe{}
	got := p.modes()
	if len(got) != 3 || got[0] != "h2.cl" || got[1] != "h2.te" || got[2] != "h2.pseudo-crlf" {
		t.Fatalf("modes = %v", got)
	}
	p.Modes = []string{"H2.TE", "bogus"}
	if got := p.modes(); len(got) != 1 || got[0] != "h2.te" {
		t.Fatalf("filtered modes = %v", got)
	}
}

func TestH2BinarySmuggleProbeInjectsOOBWithoutDialingDomain(t *testing.T) {
	t.Setenv(OOBHostEnv, "oob.example.test")
	p := &H2BinarySmuggleProbe{
		Modes:        []string{"h2.cl"},
		Authority:    "lab.test",
		Path:         "/admin",
		OOB:          true,
		AllowPlain:   true,
		Idle:         50 * time.Millisecond,
		SmuggledBody: "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"}, binaryH2Source{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Exchanges) == 0 || !strings.Contains(res.Exchanges[0].Raw, "X-Forwarded-Host: ") ||
		!strings.Contains(res.Exchanges[0].Raw, "oob.example.test") {
		t.Fatalf("OOB collision headers missing from raw frames: %+v", res.Exchanges)
	}
}

type h2StatusSource struct{ status string }

func (s h2StatusSource) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		frR := http2.NewFramer(nil, server)
		frR.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		frW := http2.NewFramer(server, nil)
		preface := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(server, preface); err != nil {
			return
		}
		writes := make(chan func(), 32)
		go func() {
			for fn := range writes {
				fn()
			}
		}()
		writes <- func() {
			_ = frW.WriteSettings()
			_ = frW.WriteSettingsAck()
		}
		for {
			f, err := frR.ReadFrame()
			if err != nil {
				close(writes)
				return
			}
			switch f := f.(type) {
			case *http2.SettingsFrame:
				if !f.IsAck() {
					writes <- func() { _ = frW.WriteSettingsAck() }
				}
			case *http2.MetaHeadersFrame:
				streamID := f.StreamID
				status := s.status
				writes <- func() {
					var hb bytes.Buffer
					enc := hpack.NewEncoder(&hb)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
					_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
					_ = frW.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      streamID,
						BlockFragment: hb.Bytes(),
						EndHeaders:    true,
						EndStream:     true,
					})
				}
			case *http2.HeadersFrame:
				streamID := f.StreamID
				status := s.status
				writes <- func() {
					var hb bytes.Buffer
					enc := hpack.NewEncoder(&hb)
					_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: status})
					_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
					_ = frW.WriteHeaders(http2.HeadersFrameParam{
						StreamID:      streamID,
						BlockFragment: hb.Bytes(),
						EndHeaders:    true,
						EndStream:     true,
					})
				}
			}
		}
	}()
	return client, nil
}

func TestH2BinarySmuggleProbeRejectsOrdinary400(t *testing.T) {
	p := &H2BinarySmuggleProbe{
		Modes:        []string{"h2.cl"},
		Authority:    "lab.test",
		Path:         "/admin",
		AllowPlain:   true,
		Idle:         100 * time.Millisecond,
		SmuggledBody: "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/admin"}, h2StatusSource{status: "400"})
	if err != nil {
		t.Fatalf("ExecuteMulti: %v", err)
	}
	if !res.ParserVerdictOwned {
		t.Fatalf("ParserVerdictOwned=false, res=%+v", res)
	}
	if res.ParserDivergence != string(ParserTargetRejected) {
		t.Fatalf("ParserDivergence=%q want %q findings=%+v", res.ParserDivergence, ParserTargetRejected, res.Findings)
	}
	for _, f := range res.Findings {
		if f.Kind == "desync_confirmed" {
			t.Fatalf("unexpected desync_confirmed: %+v", res.Findings)
		}
		if f.Kind == "engine_fault" {
			t.Fatalf("unexpected engine_fault: %+v", res.Findings)
		}
	}
	foundRejected := false
	for _, f := range res.Findings {
		if f.Kind == "h2_binary_rejected" {
			foundRejected = true
		}
	}
	if !foundRejected {
		t.Fatalf("missing h2_binary_rejected finding: %+v", res.Findings)
	}

	// Runner generic FSM must not promote an owned verdict.
	mc := newMutationConn(&discardConn{}, nil, 0, &ParserStateMachine{})
	mc.resp = []byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
	if fault := mc.finish(res, nil); fault != nil {
		t.Fatalf("finish fault: %v", fault)
	}
	if res.ParserDivergence != string(ParserTargetRejected) {
		t.Fatalf("runner overwrote verdict: %q", res.ParserDivergence)
	}
	for _, f := range res.Findings {
		if f.Kind == "desync_confirmed" {
			t.Fatalf("runner added desync_confirmed: %+v", res.Findings)
		}
	}
}

type discardConn struct{ net.Conn }

func (d *discardConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (d *discardConn) Write(p []byte) (int, error)      { return len(p), nil }
func (d *discardConn) Close() error                     { return nil }
func (d *discardConn) LocalAddr() net.Addr              { return dummyAddr("local") }
func (d *discardConn) RemoteAddr() net.Addr             { return dummyAddr("remote") }
func (d *discardConn) SetDeadline(time.Time) error      { return nil }
func (d *discardConn) SetReadDeadline(time.Time) error  { return nil }
func (d *discardConn) SetWriteDeadline(time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }

type tlsStateConn struct {
	net.Conn
	state tls.ConnectionState
}

func (c *tlsStateConn) ConnectionState() tls.ConnectionState { return c.state }

type alpnRotateSource struct {
	bad   int
	dials atomic.Int32
	recs  atomic.Int32
	rots  atomic.Int32
}

func (s *alpnRotateSource) RecordFailure(error) { s.recs.Add(1) }
func (s *alpnRotateSource) Rotate(context.Context, error) error {
	s.rots.Add(1)
	return nil
}

func (s *alpnRotateSource) Dial(context.Context) (net.Conn, error) {
	n := int(s.dials.Add(1))
	client, server := net.Pipe()
	alpn := "h2"
	if n <= s.bad {
		alpn = ""
		go func() {
			defer server.Close()
			_, _ = io.Copy(io.Discard, server)
		}()
	} else {
		go func() {
			defer server.Close()
			frR := http2.NewFramer(nil, server)
			frR.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			frW := http2.NewFramer(server, nil)
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(server, preface); err != nil {
				return
			}
			writes := make(chan func(), 32)
			go func() {
				for fn := range writes {
					fn()
				}
			}()
			writes <- func() {
				_ = frW.WriteSettings()
				_ = frW.WriteSettingsAck()
			}
			for {
				f, err := frR.ReadFrame()
				if err != nil {
					close(writes)
					return
				}
				switch f := f.(type) {
				case *http2.SettingsFrame:
					if !f.IsAck() {
						writes <- func() { _ = frW.WriteSettingsAck() }
					}
				case *http2.MetaHeadersFrame:
					streamID := f.StreamID
					writes <- func() {
						var hb bytes.Buffer
						enc := hpack.NewEncoder(&hb)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "400"})
						_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
						_ = frW.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      streamID,
							BlockFragment: hb.Bytes(),
							EndHeaders:    true,
							EndStream:     true,
						})
					}
				case *http2.HeadersFrame:
					streamID := f.StreamID
					writes <- func() {
						var hb bytes.Buffer
						enc := hpack.NewEncoder(&hb)
						_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "400"})
						_ = frW.WriteHeaders(http2.HeadersFrameParam{
							StreamID:      streamID,
							BlockFragment: hb.Bytes(),
							EndHeaders:    true,
							EndStream:     true,
						})
					}
				}
			}
		}()
	}
	return &tlsStateConn{Conn: client, state: tls.ConnectionState{NegotiatedProtocol: alpn, HandshakeComplete: true}}, nil
}

func TestH2BinarySmuggleProbeRotatesOnALPNMismatch(t *testing.T) {
	src := &alpnRotateSource{bad: 2}
	p := &H2BinarySmuggleProbe{
		Modes:        []string{"h2.cl"},
		Authority:    "lab.test",
		Path:         "/admin",
		Idle:         50 * time.Millisecond,
		SmuggledBody: "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/admin"}, src)
	if err != nil {
		t.Fatalf("ExecuteMulti: %v", err)
	}
	if src.recs.Load() < 2 {
		t.Fatalf("RecordFailure calls = %d, want >= 2", src.recs.Load())
	}
	if src.rots.Load() < 2 {
		t.Fatalf("Rotate calls = %d, want >= 2", src.rots.Load())
	}
	if src.dials.Load() < 3 {
		t.Fatalf("Dial calls = %d, want >= 3", src.dials.Load())
	}
	if res == nil {
		t.Fatal("nil result")
	}
	for _, f := range res.Findings {
		if f.Kind == "engine_fault" {
			t.Fatalf("unexpected engine_fault: %+v", res.Findings)
		}
	}
}
