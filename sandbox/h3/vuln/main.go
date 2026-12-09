// Command h3lab-vuln is a deliberately vulnerable HTTP/3 -> HTTP/1.1
// translator for the positive-control stand. It forwards the client
// Content-Length verbatim and keeps one upstream TCP connection, so a
// Content-Length larger than the DATA frame makes the origin consume the next
// request as the tail of the previous body. Do not use outside the lab.
package main

import (
	"bufio"
	"bytes"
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

	fhttp "github.com/bogdanfinn/fhttp"
	quic "github.com/bogdanfinn/quic-go-utls"
	"github.com/bogdanfinn/quic-go-utls/http3"
	utls "github.com/bogdanfinn/utls"
)

type h1Response struct {
	status  int
	headers http.Header
	body    []byte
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

	srv := &http3.Server{
		Addr:      addr,
		TLSConfig: &utls.Config{NextProtos: []string{"h3"}, Certificates: []utls.Certificate{cert}},
		QUICConfig: &quic.Config{
			InitialPacketSize:       1200,
			DisablePathMTUDiscovery: true,
			MaxIdleTimeout:          30 * time.Second,
		},
		Handler: fhttp.HandlerFunc(func(w fhttp.ResponseWriter, r *fhttp.Request) {
			resp, err := up.do(r)
			if err != nil {
				fhttp.Error(w, err.Error(), fhttp.StatusBadGateway)
				return
			}
			for key, values := range resp.headers {
				if strings.EqualFold(key, "connection") || strings.EqualFold(key, "transfer-encoding") {
					continue
				}
				for _, value := range values {
					w.Header().Add(key, value)
				}
			}
			w.WriteHeader(resp.status)
			_, _ = w.Write(resp.body)
		}),
	}
	log.Printf("vulnerable H3->H1 translator listening on %s -> %s", addr, backend)
	log.Fatal(srv.ListenAndServe())
}

func (u *upstream) do(r *fhttp.Request) (*h1Response, error) {
	ch := make(chan *h1Response, 1)
	u.pendingMu.Lock()
	u.pending = append(u.pending, ch)
	u.pendingMu.Unlock()

	var head bytes.Buffer
	fmt.Fprintf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, r.URL.RequestURI(), r.Host)
	for key, values := range r.Header {
		if strings.EqualFold(key, "content-length") {
			continue
		}
		for _, value := range values {
			fmt.Fprintf(&head, "%s: %s\r\n", key, value)
		}
	}
	// Deliberate bug: forward the declared length even when the DATA frame is
	// shorter. A correct proxy would either reject the request or recompute it.
	if r.ContentLength >= 0 {
		fmt.Fprintf(&head, "Content-Length: %d\r\n", r.ContentLength)
	}
	head.WriteString("\r\n")

	u.writeMu.Lock()
	if err := u.ensure(); err != nil {
		u.writeMu.Unlock()
		return nil, err
	}
	if _, err := u.conn.Write(head.Bytes()); err != nil {
		u.writeMu.Unlock()
		return nil, err
	}
	u.writeMu.Unlock()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buf)
			if n > 0 {
				u.writeMu.Lock()
				_, _ = u.conn.Write(buf[:n])
				u.writeMu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()

	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(8 * time.Second):
		return nil, fmt.Errorf("origin response timeout")
	}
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
