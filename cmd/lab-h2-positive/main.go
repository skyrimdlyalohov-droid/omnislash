// Command lab-h2-positive is a real TLS HTTP/2 front-end that forwards raw
// HTTP/1.1 to a local origin with a mismatched content-length. It is a lab
// positive control for H2.CL/H2.TE/CRLF transport audits.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const marker = "OMNI-H2-CL-TP"

type server struct {
	backendAddr string
	writeMu     sync.Mutex
	readMu      sync.Mutex
	backendConn net.Conn
	backendBR   *bufio.Reader
	// desyncPending is set by a mismatched H2 content-length (the poison
	// request) and cleared after the next victim request. Resetting the shared
	// H1 backend then keeps the next daemon attempt independent instead of
	// letting the previous pair's trailing "ok" response drift into it.
	desyncPending bool
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18443", "TLS H2 listen address")
	backend := flag.String("backend", "127.0.0.1:18091", "raw H1 backend address")
	flag.Parse()

	go serveBackend(*backend)
	cert, err := selfSigned()
	if err != nil {
		log.Fatal(err)
	}
	ln, err := tls.Listen("tcp", *listen, &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	})
	if err != nil {
		log.Fatal(err)
	}
	s := &server{backendAddr: *backend}
	log.Printf("lab H2 positive front %s -> %s", *listen, *backend)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go s.serveConn(conn)
	}
}

func serveBackend(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			br := bufio.NewReader(conn)
			for {
				raw, err := readBodyByMode(br, "cl")
				if err != nil {
					return
				}
				if strings.Contains(string(raw), "/omni-h2cl-marker") {
					_, _ = conn.Write(httpResponse(200, marker))
				} else {
					_, _ = conn.Write(httpResponse(200, "ok"))
				}
			}
		}(conn)
	}
}

func (s *server) serveConn(conn net.Conn) {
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

func (s *server) processStream(fr *http2.Framer, id uint32, headers http.Header, body []byte) {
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

	declared := len(body)
	if cl := headers.Get("content-length"); cl != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(cl)); err == nil {
			declared = n
		}
	}
	mismatch := declared != len(body)

	s.writeMu.Lock()
	pending := s.desyncPending
	if mismatch {
		s.desyncPending = true
	}
	resetAfter := !mismatch && pending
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
	if resetAfter {
		s.writeMu.Lock()
		if s.backendConn != nil {
			_ = s.backendConn.Close()
		}
		s.backendConn = nil
		s.backendBR = nil
		s.desyncPending = false
		s.writeMu.Unlock()
	}
	if rerr != nil {
		_ = fr.WriteRSTStream(id, http2.ErrCodeInternal)
		return
	}
	s.writeResponse(fr, id, resp.status, resp.body)
}

func (s *server) writeResponse(fr *http2.Framer, id uint32, status int, body []byte) {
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

func readBodyByMode(br *bufio.Reader, mode string) ([]byte, error) {
	var raw strings.Builder
	contentLength := 0
	chunked := false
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
		if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
			chunked = true
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if mode == "cl" {
		if contentLength > 0 {
			body := make([]byte, contentLength)
			if _, err := io.ReadFull(br, body); err != nil {
				return nil, err
			}
			raw.Write(body)
		}
		// Do not drain br.Buffered() here. In an honest H2.CL downgrade the
		// surplus DATA is the smuggled request; it must remain on the shared
		// backend socket and be parsed only when the victim request arrives.
		// Returning it as part of the outer response would create a same-stream
		// marker shortcut instead of a cross-stream desync.
		return []byte(raw.String()), nil
	}
	if chunked {
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, err
			}
			raw.WriteString(line)
			sizeText := strings.TrimSpace(line)
			if i := strings.IndexByte(sizeText, ';'); i >= 0 {
				sizeText = sizeText[:i]
			}
			size, err := strconv.ParseInt(sizeText, 16, 64)
			if err != nil || size < 0 {
				return nil, fmt.Errorf("bad chunk")
			}
			if size == 0 {
				for {
					trailer, err := br.ReadString('\n')
					if err != nil {
						return nil, err
					}
					raw.WriteString(trailer)
					if trailer == "\r\n" || trailer == "\n" {
						break
					}
				}
				break
			}
			chunk := make([]byte, size+2)
			if _, err := io.ReadFull(br, chunk); err != nil {
				return nil, err
			}
			raw.Write(chunk)
		}
	}
	return []byte(raw.String()), nil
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

func httpResponse(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", status, len(body), body))
}

func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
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
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
