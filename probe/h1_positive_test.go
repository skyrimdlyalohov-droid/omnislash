package probe

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// h1PositivePair is a real TCP front-end/back-end pair with a deliberate
// CL/TE disagreement. It is a positive control, not a mock: every request and
// response crosses a real loopback TCP socket.
type h1PositivePair struct {
	frontMode  string // "cl" or "te": how the front-end finds the body end
	backMode   string // "cl" or "te": how the origin finds the body end
	marker     string
	markerPath string

	front    net.Listener
	back     net.Listener
	writeMu  sync.Mutex
	readMu   sync.Mutex
	backConn net.Conn
	backBR   *bufio.Reader
}

func startH1PositivePair(t *testing.T, frontMode, backMode, marker, markerPath string) string {
	t.Helper()
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		front.Close()
		t.Fatal(err)
	}
	p := &h1PositivePair{
		frontMode: frontMode, backMode: backMode, marker: marker, markerPath: markerPath,
		front: front, back: back,
	}
	t.Cleanup(func() {
		front.Close()
		back.Close()
		if p.backConn != nil {
			p.backConn.Close()
		}
	})
	go p.serveBack()
	go p.serveFront()
	return front.Addr().String()
}

func (p *h1PositivePair) serveFront() {
	for {
		client, err := p.front.Accept()
		if err != nil {
			return
		}
		go p.handleClient(client)
	}
}

func (p *h1PositivePair) handleClient(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	raw, err := readBodyByMode(br, p.frontMode)
	if err != nil {
		return
	}
	p.writeMu.Lock()
	if p.backConn == nil {
		p.backConn, err = net.Dial("tcp", p.back.Addr().String())
		if err == nil {
			p.backBR = bufio.NewReader(p.backConn)
		}
	}
	if err == nil {
		_, err = p.backConn.Write(raw)
	}
	p.writeMu.Unlock()
	if err != nil {
		return
	}
	p.readMu.Lock()
	resp, rerr := readHTTPResponse(p.backBR)
	p.readMu.Unlock()
	if rerr == nil {
		_, _ = client.Write(resp)
	}
}

func (p *h1PositivePair) serveBack() {
	conn, err := p.back.Accept()
	if err != nil {
		return
	}
	br := bufio.NewReader(conn)
	for {
		raw, err := readBodyByMode(br, p.backMode)
		if err != nil {
			return
		}
		if p.isMarker(raw) {
			_, _ = conn.Write(httpResponse(200, p.marker))
		} else {
			_, _ = conn.Write(httpResponse(200, "ok"))
		}
	}
}

func (p *h1PositivePair) isMarker(raw []byte) bool {
	text := string(raw)
	if strings.HasPrefix(text, "GPOST ") || strings.Contains(text, p.markerPath) {
		return true
	}
	return false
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
	switch mode {
	case "cl":
		if contentLength > 0 {
			body := make([]byte, contentLength)
			if _, err := io.ReadFull(br, body); err != nil {
				return nil, err
			}
			raw.Write(body)
		}
		// Forward bytes already buffered after the declared body. This is the
		// byte a CL-honouring front-end leaks into the back-end stream.
		if n := br.Buffered(); n > 0 {
			extra := make([]byte, n)
			if _, err := io.ReadFull(br, extra); err == nil {
				raw.Write(extra)
			}
		}
	case "te":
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
					return nil, fmt.Errorf("bad chunk size %q", sizeText)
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
		} else if contentLength > 0 {
			body := make([]byte, contentLength)
			if _, err := io.ReadFull(br, body); err != nil {
				return nil, err
			}
			raw.Write(body)
		}
	}
	return []byte(raw.String()), nil
}

func readHTTPResponse(br *bufio.Reader) ([]byte, error) {
	var raw strings.Builder
	line, err := br.ReadString('\n')
	if err != nil {
		return nil, err
	}
	raw.WriteString(line)
	length := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		raw.WriteString(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			length, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(lower, "content-length:")))
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if length > 0 {
		body := make([]byte, length)
		if _, err := io.ReadFull(br, body); err != nil {
			return nil, err
		}
		raw.Write(body)
	}
	return []byte(raw.String()), nil
}

func httpResponse(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
		status, "OK", len(body), body))
}

func TestH1PositiveControlCLTE(t *testing.T) {
	marker := "OMNI-H1-CLTE-TP"
	addr := startH1PositivePair(t, "cl", "te", marker, "/omni-clte")
	src := fakeConnSource{dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}
	p := &SmuggleChainProbe{
		Variant:         VariantCLTE,
		VictimMethod:    "POST",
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
	if !hasHighFinding(res, "smuggle_confirmed") {
		t.Fatalf("CL.TE positive control did not confirm: %+v", res.Findings)
	}
}

func TestH1PositiveControlTECL(t *testing.T) {
	marker := "OMNI-H1-TECL-TP"
	addr := startH1PositivePair(t, "te", "cl", marker, "/omni-tecl-marker")
	src := fakeConnSource{dial: func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}
	p := &SmuggleChainProbe{
		Variant:         VariantTECL,
		SmuggledMethod:  "GET",
		SmuggledPath:    "/omni-tecl-marker",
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
	if !hasHighFinding(res, "smuggle_confirmed") {
		t.Fatalf("TE.CL positive control did not confirm: %+v", res.Findings)
	}
}

func hasHighFinding(res *Result, kind string) bool {
	if res == nil {
		return false
	}
	for _, f := range res.Findings {
		if f.Kind == kind && f.Confidence == ConfidenceHigh {
			return true
		}
	}
	return false
}
