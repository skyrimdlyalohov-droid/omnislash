package daemon

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

type fakeLookup struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeLookup) lookup(_ context.Context, _, host string) ([]net.IP, error) {
	f.mu.Lock()
	f.calls = append(f.calls, host)
	f.mu.Unlock()
	return []net.IP{net.ParseIP("203.0.113.7")}, nil
}

func (f *fakeLookup) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeScope struct {
	mu      sync.Mutex
	targets []string
}

func (s *fakeScope) CheckTarget(_ context.Context, target string) (string, error) {
	s.mu.Lock()
	s.targets = append(s.targets, target)
	s.mu.Unlock()
	return target, nil
}

func (s *fakeScope) seen(target string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.targets {
		if t == target {
			return true
		}
	}
	return false
}

func TestPrefetchDNSWarmsUniqueHostsAndCaches(t *testing.T) {
	cfg := testConfig(
		prefixJob("wcd-metrics", "job.example.test:443"),
		prefixJob("h2bin-admin", "admin.example.test:8443"),
	)
	cfg.Jobs[0].Target.Host = "job.example.test"
	cfg.Jobs[1].Target.Host = "admin.example.test"
	cfg.FullAuto.Routes = []FullAutoRoute{{Addr: "route.example.test:443", Host: "route.example.test"}}
	transport := &omnislash.Config{Scope: omnislash.ScopeConfig{
		Enabled:     true,
		AllowHosts:  []string{"api.example.test", "*.wild.example.test", "api.example.test"},
		AllowPorts:  []int{443},
		DNSCacheTTL: omnislash.Duration(time.Minute),
		DNSTimeout:  omnislash.Duration(100 * time.Millisecond),
	}}
	scope := &fakeScope{}
	lookup := &fakeLookup{}
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.lookupIP = lookup.lookup
	proxies := []*omnislash.Proxy{{Scheme: "http", Addr: "127.0.0.1:3128"}}

	got := d.PrefetchDNS(context.Background(), transport, proxies, scope)
	if got.Skipped || got.Hosts != 4 || got.Warmed != 4 || len(got.Failed) != 0 {
		t.Fatalf("prefetch = %+v, want 4 hosts warmed", got)
	}
	if n := lookup.count(); n != 4 {
		t.Fatalf("lookup calls = %d, want 4 unique hosts", n)
	}
	for _, target := range []string{
		"api.example.test:443", "route.example.test:443",
		"job.example.test:443", "admin.example.test:8443",
	} {
		if !scope.seen(target) {
			t.Fatalf("scope was not warmed for %s; targets=%v", target, scope.targets)
		}
	}
	if scope.seen("wild.example.test:443") {
		t.Fatalf("wildcard allow_host must not be resolved: %v", scope.targets)
	}

	// A second run inside the TTL must not hit the resolver again.
	again := d.PrefetchDNS(context.Background(), transport, proxies, scope)
	if again.Warmed != 4 || lookup.count() != 4 {
		t.Fatalf("cached prefetch = %+v, lookups=%d, want no extra lookups", again, lookup.count())
	}
}

func TestPrefetchDNSSkipsSocks5RemoteDNS(t *testing.T) {
	cfg := testConfig(prefixJob("wcd-metrics", "job.example.test:443"))
	transport := &omnislash.Config{Scope: omnislash.ScopeConfig{
		Enabled:    true,
		AllowHosts: []string{"api.example.test"},
	}}
	lookup := &fakeLookup{}
	d, err := New(cfg, &orderExec{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	d.lookupIP = lookup.lookup
	got := d.PrefetchDNS(context.Background(), transport,
		[]*omnislash.Proxy{{Scheme: "socks5h", Addr: "127.0.0.1:1080"}}, &fakeScope{})
	if !got.Skipped || got.Warmed != 0 || lookup.count() != 0 {
		t.Fatalf("socks5 prefetch = %+v, lookups=%d, want skipped", got, lookup.count())
	}
}

func TestPrefetchPortKeepsExplicitPort(t *testing.T) {
	ports := prefetchPort("example.test:8443", []int{443})
	if len(ports) != 1 || ports[0] != 8443 {
		t.Fatalf("ports = %v, want 8443", ports)
	}
	if got := prefetchHost(" Example.Test. ", ""); got != "example.test" {
		t.Fatalf("host = %q, want example.test", got)
	}
	if got := prefetchHost("", "example.test:"+strconv.Itoa(9443)); got != "example.test" {
		t.Fatalf("host from addr = %q", got)
	}
}
