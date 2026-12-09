// Command h3lab-backend is an HTTP/1.1 origin that records the exact request
// bytes a Caddy/Envoy H3 front-end forwards. The log is the ground truth for
// whether an H3 frame-level mutation reached the origin.
package main

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

var logMu sync.Mutex

func main() {
	addr := env("LISTEN", ":8081")
	logPath := env("RAW_LOG", "/data/raw.log")
	if err := os.MkdirAll(dir(logPath), 0o755); err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("h3lab backend listening on %s, raw log %s", addr, logPath)
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Print(err)
			continue
		}
		go serve(conn, f)
	}
}

func serve(conn net.Conn, f *os.File) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		raw, candidate, victim, err := readRequest(br)
		if err != nil {
			return
		}
		logMu.Lock()
		_, _ = f.WriteString(fmt.Sprintf("--- %d bytes ---\n%s\n", len(raw), raw))
		_ = f.Sync()
		logMu.Unlock()

		status := "200 OK"
		body := fmt.Sprintf("h3lab candidate=%s victim=%s bytes=%d", candidate, victim, len(raw))
		if !validRequestLine(raw) {
			status = "400 Bad Request"
			body = "h3lab malformed request line"
		}
		resp := fmt.Sprintf("HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s", status, len(body), body)
		if _, err := io.WriteString(conn, resp); err != nil {
			return
		}
	}
}

func readRequest(br *bufio.Reader) (string, string, string, error) {
	var head strings.Builder
	contentLength := 0
	candidate, victim := "", ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", "", "", err
		}
		head.WriteString(line)
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "content-length:") {
			v := strings.TrimSpace(strings.TrimPrefix(lower, "content-length:"))
			contentLength, _ = strconv.Atoi(v)
		}
		if strings.HasPrefix(lower, "x-omni-h3-candidate:") {
			candidate = strings.TrimSpace(strings.TrimPrefix(lower, "x-omni-h3-candidate:"))
		}
		if strings.HasPrefix(lower, "x-omni-h3-victim:") {
			victim = strings.TrimSpace(strings.TrimPrefix(lower, "x-omni-h3-victim:"))
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if contentLength > 0 {
		body := make([]byte, contentLength)
		if _, err := io.ReadFull(br, body); err != nil {
			return head.String(), candidate, victim, err
		}
		head.Write(body)
	}
	return head.String(), candidate, victim, nil
}

func validRequestLine(raw string) bool {
	line, _, _ := strings.Cut(raw, "\r\n")
	for _, method := range []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ", "OPTIONS "} {
		if strings.HasPrefix(line, method) {
			return true
		}
	}
	return false
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func dir(path string) string {
	i := strings.LastIndex(path, "/")
	if i <= 0 {
		return "."
	}
	return path[:i]
}
