package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	utls "github.com/bogdanfinn/utls"
	"github.com/quic-go/qpack"
)

const (
	h3MaxFrame       = 1 << 20
	h3MaxBody        = 1 << 20
	h3DefaultTimeout = 15 * time.Second
)

// H3Header is one HTTP/3 header field. A slice (not a map) keeps duplicate
// content-length / pseudo-header cases representable.
type H3Header struct {
	Name  string
	Value string
}

// H3Request is a frame-level request. Pseudo-headers are explicit so the probe
// can emit duplicates or forbidden ordering.
type H3Request struct {
	Method      string
	Scheme      string
	Authority   string
	Path        string
	Pseudo      []H3Header // extra pseudo-headers, in wire order
	Headers     []H3Header
	Body        []byte
	OmitHeaders bool // send DATA before HEADERS to test frame-order handling
}

// H3Frame is one parsed response frame, retained for the raw dump.
type H3Frame struct {
	Type    uint64
	Payload []byte
}

// H3Response is the decoded response plus its raw frame list.
type H3Response struct {
	Status       int
	Headers      []H3Header
	Body         []byte
	Frames       []H3Frame
	HeaderBlocks int
}

// h3PinnedPacketAddr returns the target address owned by the pinned
// PacketConn. It never resolves a hostname locally: a SOCKS5 UDP association
// already checked the target, and a local DNS lookup would leak the query and
// can disagree with the proxy-side resolution.
func h3PinnedPacketAddr(pc net.PacketConn) (net.Addr, error) {
	if pc == nil {
		return nil, errors.New("probe: nil packet conn")
	}
	if remote, ok := pc.(interface{ RemoteAddr() net.Addr }); ok {
		if addr := remote.RemoteAddr(); addr != nil {
			return addr, nil
		}
	}
	return nil, errors.New("probe: packet conn does not expose a pinned remote address")
}

// H3PacketDialer is the transport seam. *omnislash.Session and
// *omnislash.Dialer both satisfy it via ListenPacket, so every datagram still
// goes through the pinned SOCKS5 UDP association and scope check.
type H3PacketDialer interface {
	ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error)
}

// H3Transport owns one QUIC connection and the three client-initiated
// unidirectional streams required by HTTP/3.
type H3Transport struct {
	Conn    *quic.Conn
	control *quic.SendStream
	encoder *quic.SendStream
	decoder *quic.SendStream
}

// DialH3 establishes QUIC over an already-scoped PacketConn. QPACK is
// static-only: the control stream advertises a zero dynamic table and zero
// blocked streams before the first request.
func DialH3(ctx context.Context, pc net.PacketConn, addr net.Addr, serverName string, insecure bool) (*H3Transport, error) {
	tlsConf := &utls.Config{
		ServerName:         serverName,
		NextProtos:         []string{"h3"},
		MinVersion:         utls.VersionTLS13,
		InsecureSkipVerify: insecure,
	}
	conn, err := quic.Dial(ctx, pc, addr, tlsConf, NewQUICConfig())
	if err != nil {
		return nil, fmt.Errorf("probe: h3 quic dial: %w", err)
	}
	t := &H3Transport{Conn: conn}
	if err := t.initStreams(ctx); err != nil {
		_ = conn.CloseWithError(0x100, "h3 init failed")
		return nil, err
	}
	return t, nil
}

func (t *H3Transport) initStreams(ctx context.Context) error {
	var err error
	if t.control, err = t.Conn.OpenUniStreamSync(ctx); err != nil {
		return fmt.Errorf("probe: h3 control stream: %w", err)
	}
	if _, err := t.control.Write(appendQUICVarint(nil, H3StreamControl)); err != nil {
		return err
	}
	if err := writeH3Frame(t.control, H3FrameSettings, h3SettingsStaticOnly()); err != nil {
		return err
	}
	if t.encoder, err = t.Conn.OpenUniStreamSync(ctx); err != nil {
		return fmt.Errorf("probe: h3 encoder stream: %w", err)
	}
	if _, err := t.encoder.Write(appendQUICVarint(nil, H3StreamEncoder)); err != nil {
		return err
	}
	if t.decoder, err = t.Conn.OpenUniStreamSync(ctx); err != nil {
		return fmt.Errorf("probe: h3 decoder stream: %w", err)
	}
	_, err = t.decoder.Write(appendQUICVarint(nil, H3StreamDecoder))
	return err
}

// Close tears the QUIC connection down. The PacketConn is owned by the caller
// (Session.ListenPacket) and is closed by it.
func (t *H3Transport) Close() error {
	if t == nil || t.Conn == nil {
		return nil
	}
	// 0x100 is H3_NO_ERROR. CloseWithError tears the QUIC connection down
	// immediately; relying on MaxIdleTimeout would keep the UDP association
	// pinned for up to 30 seconds.
	return t.Conn.CloseWithError(0x100, "")
}

// Do sends one frame-level request and decodes the response. The stream write
// side is closed after the request so the peer observes a complete request.
func (t *H3Transport) Do(ctx context.Context, req H3Request, timeout time.Duration) (*H3Response, error) {
	stream, err := t.StartRequest(ctx, req, timeout, true)
	if err != nil {
		return nil, err
	}
	return t.ReadResponse(ctx, stream, timeout)
}

// StartRequest writes HEADERS (and optional DATA) and returns the stream. When
// closeWrite is false the request body stays open, which is required to model a
// Content-Length larger than the DATA frame in the H3.CL desync.
func (t *H3Transport) StartRequest(ctx context.Context, req H3Request, timeout time.Duration, closeWrite bool) (*quic.Stream, error) {
	if t == nil || t.Conn == nil {
		return nil, errors.New("probe: nil h3 transport")
	}
	if timeout <= 0 {
		timeout = h3DefaultTimeout
	}
	stream, err := t.Conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("probe: h3 open stream: %w", err)
	}
	headers, err := encodeH3Headers(req)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if req.OmitHeaders {
		if len(req.Body) > 0 {
			if err := writeH3Frame(stream, H3FrameData, req.Body); err != nil {
				return nil, err
			}
		}
		if err := writeH3Frame(stream, H3FrameHeaders, headers); err != nil {
			return nil, err
		}
	} else {
		if err := writeH3Frame(stream, H3FrameHeaders, headers); err != nil {
			return nil, err
		}
		if req.Body != nil {
			if err := writeH3Frame(stream, H3FrameData, req.Body); err != nil {
				return nil, err
			}
		}
	}
	if closeWrite {
		if err := stream.Close(); err != nil {
			return nil, err
		}
	}
	return stream, nil
}

// ReadResponse decodes frames from an already-open request stream.
func (t *H3Transport) ReadResponse(ctx context.Context, stream *quic.Stream, timeout time.Duration) (*H3Response, error) {
	if stream == nil {
		return nil, errors.New("probe: nil h3 stream")
	}
	defer stream.CancelRead(0x100)
	if timeout <= 0 {
		timeout = h3DefaultTimeout
	}
	return t.readResponse(ctx, stream, timeout)
}

func encodeH3Headers(req H3Request) ([]byte, error) {
	method := req.Method
	if method == "" {
		method = "GET"
	}
	scheme := req.Scheme
	if scheme == "" {
		scheme = "https"
	}
	var buf bytes.Buffer
	enc := qpack.NewEncoder(&buf)
	fields := []H3Header{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: req.Authority},
		{Name: ":path", Value: req.Path},
	}
	fields = append(fields, req.Pseudo...)
	fields = append(fields, req.Headers...)
	for _, f := range fields {
		if f.Name == "" {
			continue
		}
		if err := enc.WriteField(qpack.HeaderField{Name: f.Name, Value: f.Value}); err != nil {
			return nil, fmt.Errorf("probe: qpack encode %q: %w", f.Name, err)
		}
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func (t *H3Transport) readResponse(ctx context.Context, stream *quic.Stream, timeout time.Duration) (*H3Response, error) {
	deadline := time.Now().Add(timeout)
	_ = stream.SetReadDeadline(deadline)
	resp := &H3Response{}
	for {
		if err := ctx.Err(); err != nil {
			return resp, err
		}
		if time.Now().After(deadline) {
			return resp, context.DeadlineExceeded
		}
		frameType, payload, err := readH3Frame(stream, h3MaxFrame)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return resp, nil
			}
			if isTimeout(err) {
				return resp, nil
			}
			return resp, err
		}
		resp.Frames = append(resp.Frames, H3Frame{Type: frameType, Payload: payload})
		switch frameType {
		case H3FrameHeaders:
			resp.HeaderBlocks++
			fields, err := decodeH3Headers(payload)
			if err != nil {
				return resp, err
			}
			for _, f := range fields {
				if f.Name == ":status" {
					fmt.Sscanf(f.Value, "%d", &resp.Status)
				}
			}
			resp.Headers = append(resp.Headers, fields...)
		case H3FrameData:
			if len(resp.Body)+len(payload) > h3MaxBody {
				return resp, errH3FrameTooLarge
			}
			resp.Body = append(resp.Body, payload...)
		}
	}
}

func decodeH3Headers(payload []byte) ([]H3Header, error) {
	dec := qpack.NewDecoder().Decode(payload)
	var out []H3Header
	for {
		field, err := dec()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, fmt.Errorf("probe: qpack decode: %w", err)
		}
		out = append(out, H3Header{Name: field.Name, Value: field.Value})
	}
}

// H3HeaderValue returns the first matching header value, case-insensitively.
func H3HeaderValue(headers []H3Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}
