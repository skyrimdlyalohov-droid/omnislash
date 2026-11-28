package omnislash

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestServeStatsExposesTDASummary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Health.Enabled = false
	cfg.Audit.Enabled = false
	cfg.Gateway.Listen = ""
	proxy, err := NewProxy("http://127.0.0.1:18081", "http")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := NewPool(&cfg, []*Proxy{proxy}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	want := &TDASummary{Beta0: 2, Beta1: 1, MaxPersistence: 42, Samples: 16,
		Pairs: []PersistencePair{{Birth: 1, Death: 43, Persistence: 42}}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = ServeStats(ctx, addr, pool, nil, UIOptions{TDASummary: func() *TDASummary { return want }})
	}()

	base := "http://" + addr
	var stats Stats
	for i := 0; i < 200; i++ {
		resp, err := http.Get(base + "/stats")
		if err == nil {
			err = json.NewDecoder(resp.Body).Decode(&stats)
			_ = resp.Body.Close()
			if err == nil {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if stats.TDASummary == nil {
		t.Fatal("/stats did not expose tda_summary")
	}
	if stats.TDASummary.Beta1 != 1 || stats.TDASummary.MaxPersistence != 42 {
		t.Fatalf("tda_summary = %+v", stats.TDASummary)
	}
}
