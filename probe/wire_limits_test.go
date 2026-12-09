package probe

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGuardedConnHardDeadlineCapsSlowDrip(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		for {
			if _, err := server.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	conn := newGuardedConn(client, 1<<20, time.Second, false).(*guardedConn)
	conn.SetExchangeDeadline(time.Now().Add(40 * time.Millisecond))

	buf := make([]byte, 1)
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if _, err := conn.Read(buf); err != nil {
			if isTimeout(err) {
				return
			}
			t.Fatalf("read error = %v, want timeout from hard deadline", err)
		}
	}
	t.Fatal("hard deadline did not stop the slow-drip reader")
}

func TestReadChunkedHugeChunkStopsWithoutDrain(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("7fffffffffffffff\r\n"))
	var raw, body bytes.Buffer
	truncated, err := readChunked(br, &raw, &body, 1<<20)
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("readChunked error = %v, want ErrResponseTooLarge", err)
	}
	if !truncated {
		t.Fatal("huge chunk was not marked truncated")
	}
	if body.Len() != 0 {
		t.Fatalf("body grew to %d bytes", body.Len())
	}
}

func TestReadUntilIdleCapsResponses(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		for i := 0; i < 100; i++ {
			if _, err := server.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")); err != nil {
				return
			}
		}
	}()

	e := newExec(context.Background(), "test", Target{}, client, time.Second, 4096, 4096)
	responses := e.readUntilIdle(5 * time.Millisecond)
	if len(responses) > maxIdleResponses {
		t.Fatalf("readUntilIdle returned %d responses, cap is %d", len(responses), maxIdleResponses)
	}
}
