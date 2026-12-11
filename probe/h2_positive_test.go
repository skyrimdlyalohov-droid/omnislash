package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type h2PositiveServer struct {
	backendAddr string
	safe        bool
	writeMu     sync.Mutex
	readMu      sync.Mutex
	backendConn net.Conn
	backendBR   *bufio.Reader
}

func startH2PositiveServer(t *testing.T, backendAddr string, safe bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &h2PositiveServer{backendAddr: backendAddr, safe: safe}
	t.Cleanup(func() {
		ln.Close()
		if srv.backendConn != nil {
			srv.backendConn.Close()
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.serveConn(conn)
		}
	}()
	return ln.Addr().String()
}

func (s *h2PositiveServer) serveConn(conn net.Conn) {
	defer conn.Close()
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil {
		return
	}
	if string(preface) != http2.ClientPreface {
		return
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(); err != nil {
		return
	}

	type streamState struct {
		headers http.Header
		body    []byte
	}
	streams := map[uint32]*streamState{}
	process := func(id uint32, st *streamState) {
		s.processStream(fr, id, st.headers, st.body)
		delete(streams, id)
	}

	for {
		frame, err := fr.ReadFrame()
		if err != nil {
			return
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.PingFrame:
			if !f.IsAck() {
				_ = fr.WritePing(true, f.Data)
			}
		case *http2.HeadersFrame:
			st := streams[f.StreamID]
			if st == nil {
				st = &streamState{headers: make(http.Header)}
				streams[f.StreamID] = st
			}
			for _, field := range decodeH2HeaderBlock(f, fr) {
				st.headers.Add(field.Name, field.Value)
			}
			if f.StreamEnded() {
				process(f.StreamID, st)
			}
		case *http2.MetaHeadersFrame:
			st := streams[f.StreamID]
			if st == nil {
				st = &streamState{headers: make(http.Header)}
				streams[f.StreamID] = st
			}
			for _, field := range f.Fields {
				st.headers.Add(field.Name, field.Value)
			}
			if f.StreamEnded() {
				process(f.StreamID, st)
			}
		case *http2.DataFrame:
			st := streams[f.StreamID]
			if st == nil {
				st = &streamState{headers: make(http.Header)}
				streams[f.StreamID] = st
			}
			st.body = append(st.body, f.Data()...)
			if f.StreamEnded() {
				process(f.StreamID, st)
			}
		case *http2.RSTStreamFrame:
			delete(streams, f.StreamID)
		}
	}
}

func decodeH2HeaderBlock(f *http2.HeadersFrame, fr *http2.Framer) []hpack.HeaderField {
	fragment := f.HeaderBlockFragment()
	for !f.HeadersEnded() {
		next, err := fr.ReadFrame()
		if err != nil {
			break
		}
		cont, ok := next.(*http2.ContinuationFrame)
		if !ok {
			break
		}
		fragment = append(fragment, cont.HeaderBlockFragment()...)
		if cont.HeadersEnded() {
			break
		}
	}
	decoder := hpack.NewDecoder(4096, nil)
	fields, _ := decoder.DecodeFull(fragment)
	return fields
}

func (s *h2PositiveServer) processStream(fr *http2.Framer, id uint32, headers http.Header, body []byte) {
	if s.safe {
		if cl := headers.Get("content-length"); cl != "" {
			n, _ := strconv.Atoi(cl)
			if n != len(body) {
				s.writeResponse(fr, id, 400, []byte("bad content-length"))
				return
			}
		}
	}
	method := headers.Get(":method")
	path := headers.Get(":path")
	authority := headers.Get(":authority")
	if method == "" {
		method = "GET"
	}
	if path == "" {
		path = "/"
	}
	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, authority)
	for key, values := range headers {
		if strings.HasPrefix(key, ":") {
			continue
		}
		for _, value := range values {
			fmt.Fprintf(&head, "%s: %s\r\n", key, value)
		}
	}
	head.WriteString("\r\n")

	s.writeMu.Lock()
	if s.backendConn == nil {
		conn, err := net.Dial("tcp", s.backendAddr)
		if err == nil {
			s.backendConn = conn
			s.backendBR = bufio.NewReader(conn)
		}
	}
	var werr error
	if s.backendConn != nil {
		_, werr = s.backendConn.Write([]byte(head.String()))
		if werr == nil && len(body) > 0 {
			_, werr = s.backendConn.Write(body)
		}
	}
	s.writeMu.Unlock()
	if werr != nil {
		_ = fr.WriteRSTStream(id, http2.ErrCodeInternal)
		return
	}

	s.readMu.Lock()
	resp, rerr := readHTTPResponseParts(s.backendBR)
	s.readMu.Unlock()
	if rerr != nil {
		_ = fr.WriteRSTStream(id, http2.ErrCodeInternal)
		return
	}

	s.writeResponse(fr, id, resp.status, resp.body)
}

func (s *h2PositiveServer) writeResponse(fr *http2.Framer, id uint32, status int, body []byte) {
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	_ = enc.WriteField(hpack.HeaderField{Name: "content-length", Value: strconv.Itoa(len(body))})
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID: id, BlockFragment: block.Bytes(), EndHeaders: true, EndStream: len(body) == 0,
	}); err != nil {
		return
	}
	if len(body) > 0 {
		_ = fr.WriteData(id, true, body)
	}
}

func hasKindFinding(res *Result, kind, confidence string) bool {
	if res == nil {
		return false
	}
	for _, finding := range res.Findings {
		if finding.Kind == kind && finding.Confidence == confidence {
			return true
		}
	}
	return false
}

func TestH2CLPositiveControl(t *testing.T) {
	marker := "OMNI-H2-CL-TP"
	backendAddr := startMarkerBackend(t, marker, func(raw string) bool {
		return strings.Contains(raw, "/omni-h2cl-marker")
	})
	addr := startH2PositiveServer(t, backendAddr, false)
	src := h2TLSConnSource(addr)

	p := &H2CLProbe{
		DeclaredLength:  0,
		Method:          "POST",
		Path:            "/",
		Authority:       "127.0.0.1",
		Scheme:          "https",
		SmuggledMethod:  "GET",
		SmuggledPath:    "/omni-h2cl-marker",
		SmuggledHost:    "127.0.0.1",
		VictimMethod:    "GET",
		VictimPath:      "/victim",
		SuccessContains: marker,
		Attempts:        1,
		Timeout:         2 * time.Second,
		Idle:            100 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr, Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatal(err)
	}
	if !hasHighFinding(res, "h2_cl_confirmed") {
		t.Fatalf("H2.CL positive control did not confirm: %+v", res.Findings)
	}
}

func startMarkerBackend(t *testing.T, marker string, match func(string) bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			raw, err := readCLOnlyRequest(br)
			if err != nil {
				return
			}
			if match(string(raw)) {
				_, _ = conn.Write(httpResponse(200, marker))
			} else {
				_, _ = conn.Write(httpResponse(200, "ok"))
			}
		}
	}()
	return ln.Addr().String()
}

// readCLOnlyRequest parses exactly Content-Length bytes and leaves any surplus
// DATA in the bufio.Reader. The surplus is the smuggled request in an honest
// H2.CL downgrade; draining it here would make the marker appear on the poison
// stream and hide whether the victim stream actually received it.
func readCLOnlyRequest(br *bufio.Reader) ([]byte, error) {
	var raw strings.Builder
	contentLength := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		raw.WriteString(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(lower, "content-length:")))
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		raw.Write(body)
	}
	return []byte(raw.String()), nil
}

func TestH2TEPositiveControl(t *testing.T) {
	marker := "OMNI-H2-TE-TP"
	backendAddr := startMarkerBackend(t, marker, func(raw string) bool {
		return strings.Contains(raw, "/omni-h2te-marker")
	})
	addr := startH2PositiveServer(t, backendAddr, false)
	src := h2TLSConnSource(addr)
	p := &H2CLProbe{
		DeclaredLengths: []int{0},
		Method:          "POST",
		Path:            "/",
		Authority:       "127.0.0.1",
		Scheme:          "https",
		ExtraHeaders:    []Header{{Key: "transfer-encoding", Value: "chunked"}},
		// The honest backend keeps surplus DATA on the shared H1 socket. Make
		// that surplus itself the marker request so the next victim request
		// receives the smuggled response (victim-delivered), not the poison
		// stream.
		Body:            []byte("GET /omni-h2te-marker HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
		VictimMethod:    "GET",
		VictimPath:      "/victim",
		SuccessContains: marker,
		Attempts:        1,
		Timeout:         2 * time.Second,
		Idle:            100 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr, Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatal(err)
	}
	if !hasHighFinding(res, "h2_cl_confirmed") {
		t.Fatalf("H2.TE positive control did not confirm: %+v", res.Findings)
	}
}

func TestH2CRLFPositiveControl(t *testing.T) {
	marker := "OMNI-H2-CRLF-TP"
	backendAddr := startMarkerBackend(t, marker, func(raw string) bool {
		return strings.Contains(raw, "X-Omni: 1")
	})
	addr := startH2PositiveServer(t, backendAddr, false)
	src := h2TLSConnSource(addr)
	p := &H2CLProbe{
		DeclaredLength:  0,
		Method:          "POST",
		Path:            "/",
		Authority:       "127.0.0.1",
		Scheme:          "https",
		ExtraHeaders:    []Header{{Key: "x-inject", Value: "a\r\nX-Omni: 1"}},
		VictimMethod:    "GET",
		VictimPath:      "/victim",
		SuccessContains: marker,
		Attempts:        1,
		Timeout:         2 * time.Second,
		Idle:            100 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr, Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatal(err)
	}
	// CRLF injection reflects in the poison stream itself. It is a real
	// diagnostic, but it is not victim-delivered cross-stream H2.CL evidence.
	if hasHighFinding(res, "h2_cl_confirmed") {
		t.Fatalf("same-stream CRLF reflection was promoted to high: %+v", res.Findings)
	}
	if !hasKindFinding(res, "h2_cl_same_stream_reflection", ConfidenceMedium) {
		t.Fatalf("CRLF same-stream reflection missing: %+v", res.Findings)
	}
}

func h2TLSConnSource(addr string) fakeConnSource {
	return fakeConnSource{dial: func(ctx context.Context) (net.Conn, error) {
		dialer := &net.Dialer{}
		raw, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(raw, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			ServerName:         "127.0.0.1",
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return tlsConn, nil
	}}
}

type h1ResponseParts struct {
	status  int
	headers http.Header
	body    []byte
}

func readHTTPResponseParts(br *bufio.Reader) (*h1ResponseParts, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	var proto string
	var status int
	if _, err := fmt.Sscanf(line, "%s %d", &proto, &status); err != nil {
		return nil, err
	}
	headers := make(http.Header)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers.Add(strings.TrimSpace(key), strings.TrimSpace(value))
	}
	length, _ := strconv.Atoi(headers.Get("Content-Length"))
	body := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
	}
	return &h1ResponseParts{status: status, headers: headers, body: body}, nil
}

func TestH2CLSafeControlNoFalsePositive(t *testing.T) {
	backendAddr := startMarkerBackend(t, "should-not-appear", func(string) bool { return true })
	addr := startH2PositiveServer(t, backendAddr, true)
	src := h2TLSConnSource(addr)
	p := &H2CLProbe{
		DeclaredLength:  0,
		Method:          "POST",
		Path:            "/",
		Authority:       "127.0.0.1",
		Scheme:          "https",
		SmuggledMethod:  "GET",
		SmuggledPath:    "/omni-h2cl-marker",
		SmuggledHost:    "127.0.0.1",
		VictimMethod:    "GET",
		VictimPath:      "/victim",
		SuccessContains: "OMNI-H2-SAFE",
		Attempts:        1,
		Timeout:         2 * time.Second,
		Idle:            100 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr, Host: "127.0.0.1", Path: "/"}, src)
	if err != nil {
		t.Fatal(err)
	}
	if hasHighFinding(res, "h2_cl_confirmed") {
		t.Fatalf("safe H2 control produced a false positive: %+v", res.Findings)
	}
}
