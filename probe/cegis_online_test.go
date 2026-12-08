package probe

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type connSourceFunc func(context.Context) (net.Conn, error)

func (f connSourceFunc) Dial(ctx context.Context) (net.Conn, error) { return f(ctx) }

func TestOnlineGrammarOracleUsesPinnedSource(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	got := make(chan string, 1)
	go func() {
		br := bufio.NewReader(server)
		line, _ := br.ReadString('\n')
		got <- line
		for {
			header, err := br.ReadString('\n')
			if err != nil || header == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server,
			"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = server.Close()
	}()

	source := connSourceFunc(func(context.Context) (net.Conn, error) { return client, nil })
	oracle := (&OnlineGrammarOracle{
		Source:    source,
		Target:    Target{Addr: "example.test:80", Host: "example.test"},
		Timeout:   2 * time.Second,
		MaxHeader: 4096,
		MaxBody:   4096,
	}).Oracle(context.Background())

	status, err := oracle([]byte("GET /cegis HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if status != 400 {
		t.Fatalf("status = %d, want 400", status)
	}
	line := <-got
	if !strings.Contains(line, "/cegis") {
		t.Fatalf("oracle sent %q, want the candidate request line", line)
	}
}

func TestOnlineGrammarOracleFailsClosedWithoutSource(t *testing.T) {
	oracle := (*OnlineGrammarOracle)(nil).Oracle(context.Background())
	if _, err := oracle([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatal("nil oracle accepted a candidate")
	}
}

func TestSmuggleChainGrammarOraclesPrefersExplicitVerdict(t *testing.T) {
	calls := 0
	p := &SmuggleChainProbe{
		OnlineCEGIS: true,
		GrammarVerdict: func([]byte) (int, error) {
			calls++
			return 200, nil
		},
	}
	source := connSourceFunc(func(context.Context) (net.Conn, error) {
		t.Fatal("explicit verdict must not build a network oracle")
		return nil, nil
	})
	verdict, signal := p.grammarOracles(context.Background(), source, Target{})
	if verdict == nil || signal != nil {
		t.Fatalf("verdict=%v signal=%v", verdict, signal)
	}
	if _, err := verdict([]byte("candidate")); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("explicit verdict calls = %d, want 1", calls)
	}
}

func TestSmuggleChainOnlineCEGISRejectsNilSource(t *testing.T) {
	p := &SmuggleChainProbe{OnlineCEGIS: true}
	if _, err := p.ExecuteMulti(context.Background(), Target{Addr: "example.test:80"}, nil); err == nil {
		t.Fatal("nil source accepted with OnlineCEGIS")
	}
}

func TestSmuggleChainOnlineCEGISUsesPinnedSource(t *testing.T) {
	// Every candidate is a 400, so the CEGIS loop should reject the grammar
	// classes but still record that it ran. The server accepts connections from
	// the supplied source only; the probe has no dialer of its own.
	addr, _ := rawServer(t, func(conn net.Conn) error {
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		return writeHTTP(conn, http.StatusBadRequest)
	})
	src := &countingSource{addr: addr}
	p := &SmuggleChainProbe{
		OnlineCEGIS: true,
		Attempts:    1,
		Timeout:     2 * time.Second,
		Idle:        50 * time.Millisecond,
	}
	res, err := p.ExecuteMulti(context.Background(), Target{Addr: addr}, src)
	if err != nil {
		t.Fatal(err)
	}
	if got := src.dials.Load(); got < 7 {
		t.Fatalf("source dials = %d, want at least one per CEGIS rule", got)
	}
	if !hasFinding(res, "grammar_cegis_candidate") {
		t.Fatalf("missing grammar_cegis_candidate finding: %+v", res.Findings)
	}
}

func TestSmuggleChainGrammarOraclesBuildsOnlineWhenEnabled(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	go func() {
		br := bufio.NewReader(server)
		for {
			header, err := br.ReadString('\n')
			if err != nil || header == "\r\n" {
				break
			}
		}
		_, _ = io.WriteString(server,
			"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		_ = server.Close()
	}()

	source := connSourceFunc(func(context.Context) (net.Conn, error) { return client, nil })
	p := &SmuggleChainProbe{OnlineCEGIS: true, Timeout: 2 * time.Second}
	verdict, signal := p.grammarOracles(context.Background(), source,
		Target{Addr: "example.test:80", Host: "example.test"})
	if verdict == nil {
		t.Fatal("OnlineCEGIS did not build an oracle")
	}
	if signal != nil {
		t.Fatalf("signal = %v, want nil", signal)
	}
	status, err := verdict([]byte("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
}
