package omnislash

import (
	"errors"
	"testing"
	"time"
)

func newSelectionPool(t *testing.T, raw ...string) (*Pool, *Dialer) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.AllowDirect = false
	cfg.Scope.Enabled = false
	cfg.Strategy = StrategyRoundRobin
	proxies := make([]*Proxy, 0, len(raw))
	for _, line := range raw {
		pr, err := NewProxy(line, "socks5")
		if err != nil {
			t.Fatalf("NewProxy(%q): %v", line, err)
		}
		proxies = append(proxies, pr)
	}
	pool, err := NewPool(&cfg, proxies, nil)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	return pool, NewDialer(pool, nil)
}

func TestNewUDPSessionSelectsUDPProxyOnly(t *testing.T) {
	pool, dialer := newSelectionPool(t,
		"socks5://127.0.0.1:1080",
		"socks5+udp://127.0.0.1:1081",
	)
	if !pool.SupportsUDP() {
		t.Fatal("pool with socks5+udp must report UDP support")
	}
	session, err := dialer.NewUDPSession(time.Minute)
	if err != nil {
		t.Fatalf("NewUDPSession: %v", err)
	}
	if pr := session.Proxy(); pr == nil || !pr.SupportsUDP() {
		t.Fatalf("NewUDPSession pinned %v, want a UDP-capable proxy", pr)
	}
}

func TestNewUDPSessionFailsClosedWithoutUDP(t *testing.T) {
	pool, dialer := newSelectionPool(t, "socks5://127.0.0.1:1080")
	if pool.SupportsUDP() {
		t.Fatal("TCP-only pool reported UDP support")
	}
	if _, err := dialer.NewUDPSession(time.Minute); !errors.Is(err, ErrNoUDPProxy) {
		t.Fatalf("NewUDPSession error = %v, want ErrNoUDPProxy", err)
	}
}

func TestNewSniperSessionExcludesPrimaryAndRequiresSniper(t *testing.T) {
	_, dialer := newSelectionPool(t, "socks5://127.0.0.1:1080")
	pr := dialer.pool.Proxies()[0]
	pr.setAdmissionMode(AdmissionModeHTTPParsing)
	pr.markSuccess(time.Now(), 0)
	pr.addLatencySample(10 * time.Millisecond)
	pr.addLatencySample(11 * time.Millisecond)
	pr.addLatencySample(12 * time.Millisecond)
	if pr.Tier() != TierSniper {
		t.Fatalf("tier = %q, want %q", pr.Tier(), TierSniper)
	}
	session, err := dialer.NewSniperSessionExcluding(time.Minute, nil)
	if err != nil {
		t.Fatalf("NewSniperSessionExcluding: %v", err)
	}
	if session.Proxy() != pr {
		t.Fatalf("pinned %v, want the only sniper", session.Proxy())
	}
	if _, err := dialer.NewSniperSessionExcluding(time.Minute, []*Proxy{pr}); !errors.Is(err, ErrNoSniper) {
		t.Fatalf("excluded sniper error = %v, want ErrNoSniper", err)
	}
}
