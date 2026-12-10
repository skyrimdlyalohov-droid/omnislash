// Command lab-h1-positive is a real TCP front-end/origin pair with a CL.TE
// disagreement. It is a lab positive control, not a mock.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
)

const marker = "OMNI-H1-CLTE-TP"

type pair struct {
	backAddr string
	front    net.Listener
	back     net.Listener
	writeMu  sync.Mutex
	readMu   sync.Mutex
	upConn   net.Conn
	upBR     *bufio.Reader
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18090", "front listen address")
	backend := flag.String("backend", "127.0.0.1:18091", "backend listen address")
	flag.Parse()
	p := &pair{backAddr: *backend}
	var err error
	p.back, err = net.Listen("tcp", *backend)
	if err != nil {
		log.Fatal(err)
	}
	p.front, err = net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("lab H1 CL.TE front %s -> %s", *listen, *backend)
	go p.serveBack()
	p.serveFront()
}

func (p *pair) serveFront() {
	for {
		c, err := p.front.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *pair) handle(client net.Conn) {
	defer client.Close()
	br := bufio.NewReader(client)
	raw, err := readBodyByMode(br, "cl")
	if err != nil {
		return
	}
	p.writeMu.Lock()
	if p.upConn == nil {
		p.upConn, err = net.Dial("tcp", p.backAddr)
		if err == nil {
			p.upBR = bufio.NewReader(p.upConn)
		}
	}
	if err == nil {
		_, err = p.upConn.Write(raw)
	}
	p.writeMu.Unlock()
	if err != nil {
		return
	}
	p.readMu.Lock()
	resp, rerr := readHTTPResponse(p.upBR)
	p.readMu.Unlock()
	if rerr == nil {
		_, _ = client.Write(resp)
	}
}

func (p *pair) serveBack() {
	conn, err := p.back.Accept()
	if err != nil {
		return
	}
	br := bufio.NewReader(conn)
	for {
		raw, err := readBodyByMode(br, "te")
		if err != nil {
			return
		}
		if strings.HasPrefix(string(raw), "GPOST ") || strings.Contains(string(raw), "/omni-clte") {
			_, _ = conn.Write(httpResponse(200, marker))
		} else {
			_, _ = conn.Write(httpResponse(200, "ok"))
		}
	}
}

func readBodyByMode(br *bufio.Reader, mode string) ([]byte, error) {
	var raw strings.Builder
	cl := 0
	chunked := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		raw.WriteString(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			cl, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(lower, "content-length:")))
		}
		if strings.HasPrefix(lower, "transfer-encoding:") && strings.Contains(lower, "chunked") {
			chunked = true
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if mode == "cl" {
		if cl > 0 {
			body := make([]byte, cl)
			if _, err := io.ReadFull(br, body); err != nil {
				return nil, err
			}
			raw.Write(body)
		}
		if n := br.Buffered(); n > 0 {
			extra := make([]byte, n)
			if _, err := io.ReadFull(br, extra); err == nil {
				raw.Write(extra)
			}
		}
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
	return []byte(fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", status, len(body), body))
}
