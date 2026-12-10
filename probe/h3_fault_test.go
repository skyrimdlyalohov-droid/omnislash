package probe

import (
	"context"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"
)

type faultPacketConn struct {
	net.PacketConn
	remote    net.Addr
	loss      float64
	minJitter time.Duration
	maxJitter time.Duration
	mu        sync.Mutex
	rng       *rand.Rand
}

func (c *faultPacketConn) RemoteAddr() net.Addr { return c.remote }

func (c *faultPacketConn) jitter() {
	c.mu.Lock()
	d := c.minJitter
	if c.maxJitter > c.minJitter {
		d += time.Duration(c.rng.Int63n(int64(c.maxJitter-c.minJitter) + 1))
	}
	c.mu.Unlock()
	time.Sleep(d)
}

func (c *faultPacketConn) drop() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.rng.Float64() < c.loss
}

func (c *faultPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.jitter()
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, addr, err
		}
		if c.drop() {
			continue // discard this datagram: simulated UDP loss
		}
		return n, addr, nil
	}
}

func (c *faultPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.jitter()
	if c.drop() {
		return len(p), nil // pretend the datagram left; it was lost
	}
	return c.PacketConn.WriteTo(p, addr)
}

type faultDialer struct {
	remote    net.Addr
	loss      float64
	minJitter time.Duration
	maxJitter time.Duration
	seed      int64
}

func (d faultDialer) ListenPacket(context.Context, string, string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &faultPacketConn{
		PacketConn: pc,
		remote:     d.remote,
		loss:       d.loss,
		minJitter:  d.minJitter,
		maxJitter:  d.maxJitter,
		rng:        rand.New(rand.NewSource(d.seed)),
	}, nil
}

func TestH3CLProbeUDPFaultsNoFalsePositive(t *testing.T) {
	srv := newH3TestServer(t, false)
	p := &H3CLProbe{
		Timeout:     8 * time.Second,
		Insecure:    true,
		VictimBurst: 4,
		Vectors:     []h3CLVector{(&H3CLProbe{}).defaultVectors("127.0.0.1", "/")[0]},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := p.ExecutePacket(ctx, h3TestTarget(srv.addr()), faultDialer{
		remote:    srv.listener.Addr(),
		loss:      0.03,
		minJitter: 50 * time.Millisecond,
		maxJitter: 200 * time.Millisecond,
		seed:      11,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Kind == "h3_cl_desync" || f.Kind == "h3_cl_victim_lost" {
			t.Fatalf("UDP loss/jitter produced a false finding: %+v (payloads=%v)", f, res.Payloads)
		}
	}
}
