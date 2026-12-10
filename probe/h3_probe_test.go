package probe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	utls "github.com/bogdanfinn/utls"
	"github.com/quic-go/qpack"
)

type h3TestServer struct {
	listener          *quic.Listener
	leakCanary        bool
	dynamic           bool
	wafOnCandidate    bool
	lengthJitter      bool
	mixedWAF          bool
	jsonErrorOnAttack bool
	jsonAttack        bool
	jsonCount         int
	mu                sync.Mutex
	lastCanary        string
	maxTableCap       uint64
	blocked           uint64
	settingsSet       bool
	banned            bool
	banCount          int
}

func newH3TestServer(t *testing.T, leakCanary bool) *h3TestServer {
	return newH3TestServerMode(t, leakCanary, false, false)
}

func newH3TestServerMode(t *testing.T, leakCanary, dynamic, wafOnCandidate bool) *h3TestServer {
	return newH3TestServerFull(t, leakCanary, dynamic, wafOnCandidate, false, false)
}

func newH3TestServerFull(t *testing.T, leakCanary, dynamic, wafOnCandidate, lengthJitter, mixedWAF bool) *h3TestServer {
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
	tlsConf := &utls.Config{
		NextProtos:   []string{"h3"},
		Certificates: []utls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	ln, err := quic.ListenAddr("127.0.0.1:0", tlsConf, NewQUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	s := &h3TestServer{
		listener: ln, leakCanary: leakCanary, dynamic: dynamic,
		wafOnCandidate: wafOnCandidate, lengthJitter: lengthJitter, mixedWAF: mixedWAF,
	}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

func (s *h3TestServer) addr() string { return s.listener.Addr().String() }

func (s *h3TestServer) enableJSONError() {
	s.mu.Lock()
	s.jsonErrorOnAttack = true
	s.mu.Unlock()
}

func (s *h3TestServer) serve() {
	for {
		conn, err := s.listener.Accept(context.Background())
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *h3TestServer) serveConn(conn *quic.Conn) {
	go func() {
		for {
			stream, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go s.readUni(stream)
		}
	}()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go s.serveRequest(stream)
	}
}

func (s *h3TestServer) readUni(stream *quic.ReceiveStream) {
	typ, err := readQUICVarint(stream)
	if err != nil {
		return
	}
	if typ != H3StreamControl {
		_, _ = io.Copy(io.Discard, stream)
		return
	}
	frameType, payload, err := readH3Frame(stream, h3MaxFrame)
	if err != nil || frameType != H3FrameSettings {
		return
	}
	rest := payload
	for len(rest) > 0 {
		id, next, err := consumeQUICVarint(rest)
		if err != nil {
			return
		}
		value, next, err := consumeQUICVarint(next)
		if err != nil {
			return
		}
		rest = next
		s.mu.Lock()
		switch id {
		case H3SettingQPACKMaxTableCapacity:
			s.maxTableCap = value
			s.settingsSet = true
		case H3SettingQPACKBlockedStreams:
			s.blocked = value
		}
		s.mu.Unlock()
	}
}

func (s *h3TestServer) serveRequest(stream *quic.Stream) {
	defer stream.Close()
	var headers []H3Header
	// Respond after HEADERS (or the first DATA frame) instead of waiting for
	// END_STREAM: the H3.CL candidate deliberately keeps its stream open.
	for {
		frameType, payload, err := readH3Frame(stream, h3MaxFrame)
		if err != nil {
			return
		}
		if frameType == H3FrameHeaders {
			fields, err := decodeH3Headers(payload)
			if err != nil {
				return
			}
			headers = append(headers, fields...)
			if len(fields) > 0 {
				break
			}
			continue
		}
		if frameType == H3FrameData {
			break
		}
	}
	path := H3HeaderValue(headers, ":path")
	candidate := H3HeaderValue(headers, "x-omni-h3-candidate")
	victim := H3HeaderValue(headers, "x-omni-h3-victim")
	contentLength := H3HeaderValue(headers, "content-length")
	transferEncoding := H3HeaderValue(headers, "transfer-encoding")
	status := 200
	for _, h := range headers {
		if h.Name == ":path" && h.Value == "/h3-shadow" {
			status = 400
		}
	}

	s.mu.Lock()
	if s.wafOnCandidate && (transferEncoding != "" || contentLength == "64") {
		s.banned = true
	}
	attackCandidate := s.jsonErrorOnAttack && (transferEncoding != "" || contentLength == "64")
	if attackCandidate {
		s.jsonAttack = true
	}
	jsonResponse := false
	if s.jsonAttack && !attackCandidate && s.jsonCount < 1 {
		s.jsonCount++
		jsonResponse = true
	}
	banned := s.banned
	banCount := 0
	if banned {
		s.banCount++
		banCount = s.banCount
	}
	s.mu.Unlock()
	if banned {
		if s.mixedWAF {
			switch {
			case banCount <= 3:
				status = 200
			case banCount == 4:
				status = 429
			case banCount == 5:
				status = 400
			default:
				status = 503
			}
		} else {
			status = 403
		}
	}

	if candidate != "" {
		s.mu.Lock()
		s.lastCanary = candidate
		s.mu.Unlock()
	}
	body := fmt.Sprintf("ok path=%s candidate=%s victim=%s", path, candidate, victim)
	contentType := "text/html"
	if jsonResponse {
		contentType = "application/json"
		body = `{"error":"rate limit"}`
	}
	if s.dynamic && !jsonResponse {
		body = fmt.Sprintf("<html><body><p>nonce=%s ts=%d</p><p>candidate=%s victim=%s</p></body></html>",
			probeTestNonce(), time.Now().UnixNano(), candidate, victim)
	}
	if s.lengthJitter {
		body += strings.Repeat("x", int(time.Now().UnixNano()%97))
	}
	if s.leakCanary && victim != "" {
		s.mu.Lock()
		leak := s.lastCanary
		s.mu.Unlock()
		body += " leaked=" + leak
	}
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: fmt.Sprintf("%d", status)})
	_ = enc.WriteField(qpack.HeaderField{Name: "content-type", Value: contentType})
	_ = enc.Close()
	if err := writeH3Frame(stream, H3FrameHeaders, block.Bytes()); err != nil {
		return
	}
	_ = writeH3Frame(stream, H3FrameData, []byte(body))
}

func probeTestNonce() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%x", b[:])
}

type loopbackPacketDialer struct{ remote net.Addr }

func (d loopbackPacketDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &loopbackRemoteConn{PacketConn: pc, remote: d.remote}, nil
}

type loopbackRemoteConn struct {
	net.PacketConn
	remote net.Addr
}

func (c *loopbackRemoteConn) RemoteAddr() net.Addr { return c.remote }

func h3TestTarget(addr string) Target {
	return Target{Addr: addr, Host: "localhost", Path: "/"}
}

func TestH3QUICHandshakeAndStaticQPACK(t *testing.T) {
	srv := newH3TestServer(t, false)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	addr, _ := net.ResolveUDPAddr("udp", srv.addr())
	tr, err := DialH3(context.Background(), pc, addr, "localhost", true)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()

	resp, err := tr.Do(context.Background(), H3Request{
		Method: "GET", Authority: "localhost", Path: "/frame",
		Headers: []H3Header{{Name: "x-omni-h3-candidate", Value: "cand-1"}},
	}, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 {
		t.Fatalf("status = %d, want 200", resp.Status)
	}
	if !bytes.Contains(resp.Body, []byte("path=/frame")) {
		t.Fatalf("body = %q", resp.Body)
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !srv.settingsSet || srv.maxTableCap != 0 || srv.blocked != 0 {
		t.Fatalf("QPACK settings = cap=%d blocked=%d set=%t, want 0/0/true", srv.maxTableCap, srv.blocked, srv.settingsSet)
	}
}

func TestH3ProbeNoEffectWithCleanVictim(t *testing.T) {
	srv := newH3TestServer(t, false)
	p := &H3DifferentialProbe{Timeout: 2 * time.Second, Insecure: true}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(res, "h3_frame_desync") {
		t.Fatalf("clean victim produced a desync finding: %+v", res.Findings)
	}
}

func TestH3ProbeDetectsCanaryLeak(t *testing.T) {
	srv := newH3TestServer(t, true)
	p := &H3DifferentialProbe{Timeout: 2 * time.Second, Insecure: true, MaxCases: 1}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	if !hasFinding(res, "h3_frame_desync") {
		t.Fatalf("canary leak was not detected: %+v", res.Findings)
	}
}

func TestH3ProbeReportsFrontendRejectWithoutFinding(t *testing.T) {
	srv := newH3TestServer(t, false)
	p := &H3DifferentialProbe{
		Timeout: 2 * time.Second, Insecure: true,
		Cases: []H3Mutation{{Name: "duplicate-path", Pseudo: []H3Header{{Name: ":path", Value: "/h3-shadow"}}}},
	}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	if hasFinding(res, "h3_frame_desync") {
		t.Fatalf("400 front-end reject became a desync: %+v", res.Findings)
	}
	if !hasFinding(res, FindingTargetRejected) {
		t.Fatalf("missing target_rejected finding: %+v", res.Findings)
	}
}

func TestH3CLProbeDynamicBodyIsStable(t *testing.T) {
	srv := newH3TestServerMode(t, false, true, false)
	p := &H3CLProbe{Timeout: 2 * time.Second, Insecure: true, VictimBurst: 4}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h3_cl_desync" || f.Kind == "h3_te_desync" || f.Kind == "h3_control_unstable" {
			t.Fatalf("dynamic HTML produced a false finding: %+v", f)
		}
	}
}

func TestH3CLProbeUniformWAFIsNotDesync(t *testing.T) {
	srv := newH3TestServerMode(t, false, false, true)
	p := &H3CLProbe{Timeout: 2 * time.Second, Insecure: true, VictimBurst: 4}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("uniform 403 batch must not produce a finding: %+v", res.Findings)
	}
}

type fakeRemotePacketConn struct {
	remote net.Addr
}

func (c *fakeRemotePacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (c *fakeRemotePacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, io.EOF }
func (c *fakeRemotePacketConn) Close() error                           { return nil }
func (c *fakeRemotePacketConn) LocalAddr() net.Addr                    { return c.remote }
func (c *fakeRemotePacketConn) RemoteAddr() net.Addr                   { return c.remote }
func (c *fakeRemotePacketConn) SetDeadline(time.Time) error            { return nil }
func (c *fakeRemotePacketConn) SetReadDeadline(time.Time) error        { return nil }
func (c *fakeRemotePacketConn) SetWriteDeadline(time.Time) error       { return nil }

type fakeNoRemotePacketConn struct{ fakeRemotePacketConn }

func (c *fakeNoRemotePacketConn) RemoteAddr() net.Addr { return nil }

func TestH3PinnedAddrDoesNotResolveHostname(t *testing.T) {
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}
	pc := &fakeRemotePacketConn{remote: remote}
	addr, err := h3PinnedPacketAddr(pc)
	if err != nil {
		t.Fatal(err)
	}
	if addr.String() != remote.String() {
		t.Fatalf("pinned addr = %s, want %s", addr, remote)
	}

	if _, err := h3PinnedPacketAddr(&fakeNoRemotePacketConn{}); err == nil {
		t.Fatal("a packet conn without RemoteAddr must fail closed, not fall back to DNS")
	}
}

func TestH3CLProbeLengthJitterIsNotDesync(t *testing.T) {
	srv := newH3TestServerFull(t, false, true, false, true, false)
	p := &H3CLProbe{Timeout: 2 * time.Second, Insecure: true, VictimBurst: 4}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h3_cl_desync" || f.Kind == "h3_te_desync" {
			t.Fatalf("length jitter at the same status produced a desync: %+v", f)
		}
	}
}

func TestH3CLProbeMixedWAFIsNotDesync(t *testing.T) {
	srv := newH3TestServerFull(t, false, false, true, false, true)
	p := &H3CLProbe{Timeout: 2 * time.Second, Insecure: true, VictimBurst: 4}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h3_cl_desync" || f.Kind == "h3_te_desync" {
			t.Fatalf("mixed WAF batch produced a desync: %+v", f)
		}
	}
	exercised := false
	for _, payload := range res.Payloads {
		if strings.Contains(payload, "h3-cl-post") && strings.Contains(payload, "blocked=1") && strings.Contains(payload, "shifted=1") {
			exercised = true
		}
	}
	if !exercised {
		t.Fatalf("mixed WAF test did not exercise blocked+shifted: %v", res.Payloads)
	}
}

func TestH3QPACKEncodesTransferEncoding(t *testing.T) {
	req := H3Request{
		Method: "POST", Authority: "localhost", Path: "/te",
		Headers: []H3Header{{Name: "transfer-encoding", Value: "chunked"}},
	}
	block, err := encodeH3Headers(req)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := decodeH3Headers(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fields {
		if f.Name == "transfer-encoding" && f.Value == "chunked" {
			return
		}
	}
	t.Fatalf("transfer-encoding is missing from the QPACK block: %+v", fields)
}

func TestH3CLProbeSameStatusJSONErrorIsNotDesync(t *testing.T) {
	srv := newH3TestServer(t, false)
	srv.enableJSONError()
	p := &H3CLProbe{Timeout: 2 * time.Second, Insecure: true, VictimBurst: 4}
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{remote: srv.listener.Addr()})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h3_cl_desync" || f.Kind == "h3_te_desync" {
			t.Fatalf("200 application/json error was treated as a desync: %+v", f)
		}
	}
}
