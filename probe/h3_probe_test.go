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
	"sync"
	"testing"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	utls "github.com/bogdanfinn/utls"
	"github.com/quic-go/qpack"
)

type h3TestServer struct {
	listener    *quic.Listener
	leakCanary  bool
	mu          sync.Mutex
	lastCanary  string
	maxTableCap uint64
	blocked     uint64
	settingsSet bool
}

func newH3TestServer(t *testing.T, leakCanary bool) *h3TestServer {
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
	s := &h3TestServer{listener: ln, leakCanary: leakCanary}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

func (s *h3TestServer) addr() string { return s.listener.Addr().String() }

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
	for {
		frameType, payload, err := readH3Frame(stream, h3MaxFrame)
		if err != nil {
			if err == io.EOF {
				break
			}
			return
		}
		if frameType == H3FrameHeaders {
			fields, err := decodeH3Headers(payload)
			if err != nil {
				return
			}
			headers = append(headers, fields...)
		}
	}
	path := H3HeaderValue(headers, ":path")
	candidate := H3HeaderValue(headers, "x-omni-h3-candidate")
	victim := H3HeaderValue(headers, "x-omni-h3-victim")
	status := 200
	for _, h := range headers {
		if h.Name == ":path" && h.Value == "/h3-shadow" {
			status = 400
		}
	}
	if candidate != "" {
		s.mu.Lock()
		s.lastCanary = candidate
		s.mu.Unlock()
	}
	body := fmt.Sprintf("ok path=%s candidate=%s victim=%s", path, candidate, victim)
	if s.leakCanary && victim != "" {
		s.mu.Lock()
		leak := s.lastCanary
		s.mu.Unlock()
		body += " leaked=" + leak
	}
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: fmt.Sprintf("%d", status)})
	_ = enc.Close()
	if err := writeH3Frame(stream, H3FrameHeaders, block.Bytes()); err != nil {
		return
	}
	_ = writeH3Frame(stream, H3FrameData, []byte(body))
}

type loopbackPacketDialer struct{}

func (loopbackPacketDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}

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
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{})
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
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{})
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
	res, err := p.ExecutePacket(context.Background(), h3TestTarget(srv.addr()), loopbackPacketDialer{})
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
