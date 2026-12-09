// Command h3lab-vuln is a deliberately vulnerable HTTP/3 -> HTTP/1.1
// translator for the positive-control stand. It speaks the H3 frame layer
// directly (so it can forward forbidden headers such as Transfer-Encoding),
// forwards Content-Length verbatim, and keeps one upstream TCP connection.
// A framing mismatch therefore makes the origin consume the next request as
// the tail of the previous body. Do not use outside the lab.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/bogdanfinn/quic-go-utls"
	utls "github.com/bogdanfinn/utls"
	"github.com/quic-go/qpack"
)

const h3MaxFrame = 1 << 20

type h1Response struct {
	status  int
	headers http.Header
	body    []byte
}

type h3Header struct {
	name  string
	value string
}

type upstream struct {
	addr string

	writeMu sync.Mutex
	conn    net.Conn
	br      *bufio.Reader

	pendingMu sync.Mutex
	pending   []chan *h1Response
}

func main() {
	addr := env("LISTEN", ":8443")
	backend := env("BACKEND", "backend:8081")
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	up := &upstream{addr: backend}
	go up.readLoop()

	tlsConf := &utls.Config{NextProtos: []string{"h3"}, Certificates: []utls.Certificate{cert}}
	ln, err := quic.ListenAddr(addr, tlsConf, &quic.Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
		MaxIdleTimeout:          30 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("vulnerable H3->H1 translator listening on %s -> %s", addr, backend)
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Print(err)
			continue
		}
		go serveConn(conn, up)
	}
}

func serveConn(conn *quic.Conn, up *upstream) {
	// Server control stream with static-only QPACK settings.
	go func() {
		ctrl, err := conn.OpenUniStreamSync(context.Background())
		if err != nil {
			return
		}
		_, _ = ctrl.Write(appendVarint(nil, h3StreamControl))
		_ = writeFrame(ctrl, h3FrameSettings, staticSettings())
	}()
	go func() {
		for {
			stream, err := conn.AcceptUniStream(context.Background())
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, stream) }()
		}
	}()
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go serveRequest(stream, up)
	}
}

func serveRequest(stream *quic.Stream, up *upstream) {
	defer stream.Close()

	var pendingData [][]byte
	var headers []h3Header
	for {
		frameType, payload, err := readFrame(stream, h3MaxFrame)
		if err != nil {
			return
		}
		if frameType == h3FrameData {
			pendingData = append(pendingData, payload)
			continue
		}
		if frameType != h3FrameHeaders {
			continue
		}
		fields, err := decodeHeaders(payload)
		if err != nil {
			return
		}
		headers = fields
		break
	}

	method := headerValue(headers, ":method")
	path := headerValue(headers, ":path")
	authority := headerValue(headers, ":authority")
	if method == "" {
		method = "GET"
	}
	if path == "" {
		path = "/"
	}
	if authority == "" {
		authority = "localhost"
	}

	var head bytes.Buffer
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, authority)
	for _, h := range headers {
		if strings.HasPrefix(h.name, ":") {
			continue
		}
		fmt.Fprintf(&head, "%s: %s\r\n", h.name, h.value)
	}
	head.WriteString("\r\n")

	ch, err := up.start(head.Bytes())
	if err != nil {
		return
	}
	for _, data := range pendingData {
		up.writeBody(data)
	}

	go func() {
		for {
			frameType, payload, err := readFrame(stream, h3MaxFrame)
			if err != nil {
				return
			}
			if frameType == h3FrameData {
				up.writeBody(payload)
			}
		}
	}()

	select {
	case resp := <-ch:
		writeResponse(stream, resp)
	case <-time.After(8 * time.Second):
		_ = writeFrame(stream, h3FrameHeaders, statusBlock(502))
	}
}

func (u *upstream) start(head []byte) (chan *h1Response, error) {
	ch := make(chan *h1Response, 1)
	u.pendingMu.Lock()
	u.pending = append(u.pending, ch)
	u.pendingMu.Unlock()

	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	if err := u.ensure(); err != nil {
		return nil, err
	}
	if _, err := u.conn.Write(head); err != nil {
		return nil, err
	}
	return ch, nil
}

func (u *upstream) writeBody(p []byte) {
	u.writeMu.Lock()
	if u.conn != nil {
		_, _ = u.conn.Write(p)
	}
	u.writeMu.Unlock()
}

func (u *upstream) ensure() error {
	if u.conn != nil {
		return nil
	}
	conn, err := net.DialTimeout("tcp", u.addr, 3*time.Second)
	if err != nil {
		return err
	}
	u.conn = conn
	u.br = bufio.NewReader(conn)
	return nil
}

func (u *upstream) readLoop() {
	for {
		u.writeMu.Lock()
		err := u.ensure()
		br := u.br
		u.writeMu.Unlock()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		resp, err := readH1Response(br)
		if err != nil {
			u.writeMu.Lock()
			if u.conn != nil {
				_ = u.conn.Close()
			}
			u.conn, u.br = nil, nil
			u.writeMu.Unlock()
			time.Sleep(50 * time.Millisecond)
			continue
		}
		u.pendingMu.Lock()
		if len(u.pending) == 0 {
			u.pendingMu.Unlock()
			continue
		}
		ch := u.pending[0]
		u.pending = u.pending[1:]
		u.pendingMu.Unlock()
		ch <- resp
	}
}

func readH1Response(br *bufio.Reader) (*h1Response, error) {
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
	return &h1Response{status: status, headers: headers, body: body}, nil
}

func writeResponse(stream *quic.Stream, resp *h1Response) {
	if resp == nil {
		return
	}
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(resp.status)})
	for key, values := range resp.headers {
		if strings.EqualFold(key, "connection") || strings.EqualFold(key, "transfer-encoding") {
			continue
		}
		for _, value := range values {
			_ = enc.WriteField(qpack.HeaderField{Name: strings.ToLower(key), Value: value})
		}
	}
	_ = enc.Close()
	_ = writeFrame(stream, h3FrameHeaders, block.Bytes())
	if len(resp.body) > 0 {
		_ = writeFrame(stream, h3FrameData, resp.body)
	}
}

func statusBlock(status int) []byte {
	var block bytes.Buffer
	enc := qpack.NewEncoder(&block)
	_ = enc.WriteField(qpack.HeaderField{Name: ":status", Value: strconv.Itoa(status)})
	_ = enc.Close()
	return block.Bytes()
}

func decodeHeaders(payload []byte) ([]h3Header, error) {
	dec := qpack.NewDecoder().Decode(payload)
	var out []h3Header
	for {
		field, err := dec()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out = append(out, h3Header{name: field.Name, value: field.Value})
	}
}

func headerValue(headers []h3Header, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.name, name) {
			return h.value
		}
	}
	return ""
}

func selfSigned() (utls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return utls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return utls.Certificate{}, err
	}
	return utls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
