package probe

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

type binaryH2Source struct{}

func (binaryH2Source) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		go func() { _, _ = io.Copy(io.Discard, server) }()
		w := http2.NewFramer(server, nil)
		_ = w.WriteSettings()
		var hb bytes.Buffer
		enc := hpack.NewEncoder(&hb)
		_ = enc.WriteField(hpack.HeaderField{Name: ":status", Value: "200"})
		_ = enc.WriteField(hpack.HeaderField{Name: "content-type", Value: "text/plain"})
		_ = w.WriteHeaders(http2.HeadersFrameParam{
			StreamID: 1, BlockFragment: hb.Bytes(), EndHeaders: true,
		})
		_ = w.WriteData(1, true, []byte("queued-victim"))
	}()
	return client, nil
}

func TestH2BinarySmuggleProbeRecordsExactFramesAndConfirmsMarker(t *testing.T) {
	p := &H2BinarySmuggleProbe{
		Modes:           []string{"h2.cl"},
		Authority:       "lab.test",
		Path:            "/admin",
		DeclaredLength:  0,
		SmuggledBody:    "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
		SuccessContains: "queued-victim",
		AllowPlain:      true,
		Idle:            time.Second,
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"}, binaryH2Source{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range res.Findings {
		if f.Kind == "h2_binary_smuggle_confirmed" && f.Confidence == ConfidenceHigh {
			found = true
		}
	}
	if !found {
		t.Fatalf("no confirmation finding: %+v", res.Findings)
	}
	if len(res.Exchanges) == 0 || !strings.HasPrefix(res.Exchanges[0].Raw, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
		t.Fatalf("raw exchange does not contain the client preface: %+v", res.Exchanges)
	}
	if res.RawPair == nil || !bytes.Equal([]byte(res.RawPair.Mutated), []byte(res.Exchanges[0].Raw)) {
		t.Fatalf("RawPair is not byte-identical to the wire exchange: %+v", res.RawPair)
	}
	if len(res.Responses) != 1 || res.Responses[0].Version != "HTTP/2" || res.Responses[0].Status != 200 {
		t.Fatalf("responses = %+v", res.Responses)
	}
}

func TestH2BinarySmuggleProbeEnumeratesModes(t *testing.T) {
	p := &H2BinarySmuggleProbe{}
	got := p.modes()
	if len(got) != 3 || got[0] != "h2.cl" || got[1] != "h2.te" || got[2] != "h2.pseudo-crlf" {
		t.Fatalf("modes = %v", got)
	}
	p.Modes = []string{"H2.TE", "bogus"}
	if got := p.modes(); len(got) != 1 || got[0] != "h2.te" {
		t.Fatalf("filtered modes = %v", got)
	}
}

func TestH2BinarySmuggleProbeInjectsOOBWithoutDialingDomain(t *testing.T) {
	t.Setenv(OOBHostEnv, "oob.example.test")
	p := &H2BinarySmuggleProbe{
		Modes:        []string{"h2.cl"},
		Authority:    "lab.test",
		Path:         "/admin",
		OOB:          true,
		AllowPlain:   true,
		Idle:         50 * time.Millisecond,
		SmuggledBody: "GET /admin HTTP/1.1\r\nHost: lab.test\r\n\r\n",
	}
	res, err := p.ExecuteMulti(context.Background(),
		Target{Addr: "lab.test:443", Host: "lab.test", Path: "/"}, binaryH2Source{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Exchanges) == 0 || !strings.Contains(res.Exchanges[0].Raw, "X-Forwarded-Host: ") ||
		!strings.Contains(res.Exchanges[0].Raw, "oob.example.test") {
		t.Fatalf("OOB collision headers missing from raw frames: %+v", res.Exchanges)
	}
}
