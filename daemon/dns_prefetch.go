package daemon

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// targetChecker is the subset of omnislash.Scope used by startup DNS warming.
// Keeping it as an interface lets the prefetch be tested without a resolver or
// a socket.
type targetChecker interface {
	CheckTarget(ctx context.Context, target string) (string, error)
}

// DNSPrefetchResult reports a best-effort warm-up. A failure is never fatal:
// the probe still resolves the host on its own, with the normal scope timeout.
type DNSPrefetchResult struct {
	Hosts   int      `json:"hosts"`
	Warmed  int      `json:"warmed"`
	Failed  []string `json:"failed,omitempty"`
	Skipped bool     `json:"skipped,omitempty"`
}

type dnsCacheEntry struct {
	ips     []net.IP
	expires time.Time
}

type prefetchTarget struct {
	host  string
	ports []int
}

// PrefetchDNS resolves every unique host declared by the scope, full-auto
// routes/targets and jobs before the first probe runs. In parallel it warms the
// scope's own cache through CheckTarget, which is the path a probe actually
// uses; a first-run resolver timeout then cannot consume a job's context.
//
// A pool that tunnels domains through SOCKS5 (with or without the socks5h
// alias) resolves remotely, so local warming is skipped for it.
func (d *Daemon) PrefetchDNS(ctx context.Context, transport *omnislash.Config,
	proxies []*omnislash.Proxy, scope targetChecker) DNSPrefetchResult {
	if d == nil {
		return DNSPrefetchResult{Skipped: true}
	}
	targets := prefetchTargets(d.cfg, transport)
	if len(targets) == 0 || onlyRemoteDNS(proxies, transport) {
		return DNSPrefetchResult{Hosts: len(targets), Skipped: true}
	}
	timeout := 3 * time.Second
	ttl := 5 * time.Minute
	if transport != nil {
		if t := transport.Scope.DNSTimeout.Std(); t > 0 {
			timeout = t
		}
		if t := transport.Scope.DNSCacheTTL.Std(); t > 0 {
			ttl = t
		}
	}
	lookup := d.lookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIP
	}

	hosts := make([]string, 0, len(targets))
	for host := range targets {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)

	jobs := make(chan prefetchTarget)
	var wg sync.WaitGroup
	var mu sync.Mutex
	res := DNSPrefetchResult{Hosts: len(hosts)}
	workers := 8
	if workers > len(hosts) {
		workers = len(hosts)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				d.prefetchHost(ctx, target, lookup, scope, timeout, ttl, &res, &mu)
			}
		}()
	}
send:
	for _, host := range hosts {
		ports := make([]int, 0, len(targets[host]))
		for port := range targets[host] {
			ports = append(ports, port)
		}
		sort.Ints(ports)
		select {
		case jobs <- prefetchTarget{host: host, ports: ports}:
		case <-ctx.Done():
			break send
		}
	}
	close(jobs)
	wg.Wait()
	sort.Strings(res.Failed)
	return res
}

func (d *Daemon) prefetchHost(ctx context.Context, target prefetchTarget,
	lookup func(context.Context, string, string) ([]net.IP, error),
	scope targetChecker, timeout, ttl time.Duration, res *DNSPrefetchResult, mu *sync.Mutex) {
	now := d.now()
	lookupOK := false
	if d.dnsFresh(target.host, now) {
		lookupOK = true
	} else {
		cctx, cancel := context.WithTimeout(ctx, timeout)
		ips, err := lookup(cctx, "ip", target.host)
		cancel()
		if err == nil && len(ips) > 0 {
			lookupOK = true
			d.dnsMu.Lock()
			if d.dnsCache == nil {
				d.dnsCache = make(map[string]dnsCacheEntry, len(target.ports)+8)
			}
			if len(d.dnsCache) > 4096 {
				clear(d.dnsCache)
			}
			d.dnsCache[target.host] = dnsCacheEntry{
				ips:     append([]net.IP(nil), ips...),
				expires: now.Add(ttl),
			}
			d.dnsMu.Unlock()
		} else if d.log != nil {
			d.log.Debug("DNS prefetch lookup failed", "host", target.host, "error", err)
		}
	}

	// CheckTarget is the resolver path the probes take. Populating it with a
	// generous startup context is what prevents a cold 3s timeout from eating
	// the first job's budget. Literal IPs need no warming.
	scopeOK := false
	if scope != nil {
		for _, port := range target.ports {
			cctx, cancel := context.WithTimeout(ctx, timeout)
			_, err := scope.CheckTarget(cctx, net.JoinHostPort(target.host, strconv.Itoa(port)))
			cancel()
			if err == nil {
				scopeOK = true
				continue
			}
			if d.log != nil {
				d.log.Debug("scope DNS warm-up failed", "host", target.host, "port", port, "error", err)
			}
		}
	}
	mu.Lock()
	if lookupOK || scopeOK {
		res.Warmed++
	} else {
		res.Failed = append(res.Failed, target.host)
	}
	mu.Unlock()
}

func (d *Daemon) dnsFresh(host string, now time.Time) bool {
	d.dnsMu.Lock()
	defer d.dnsMu.Unlock()
	entry, ok := d.dnsCache[host]
	return ok && now.Before(entry.expires) && len(entry.ips) > 0
}

func prefetchTargets(cfg Config, transport *omnislash.Config) map[string]map[int]struct{} {
	out := make(map[string]map[int]struct{})
	add := func(rawHost, rawAddr string, ports ...int) {
		host := prefetchHost(rawHost, rawAddr)
		if host == "" || strings.Contains(host, "*") || net.ParseIP(host) != nil {
			return
		}
		if _, ok := out[host]; !ok {
			out[host] = make(map[int]struct{})
		}
		for _, port := range ports {
			if port > 0 && port <= 65535 {
				out[host][port] = struct{}{}
			}
		}
	}
	defaultPorts := []int{443}
	if transport != nil && transport.Scope.Enabled {
		if len(transport.Scope.AllowPorts) > 0 {
			defaultPorts = transport.Scope.AllowPorts
		}
		for _, raw := range transport.Scope.AllowHosts {
			add(raw, "", defaultPorts...)
		}
	}
	for _, route := range cfg.FullAuto.Routes {
		add(route.Host, route.Addr, prefetchPort(route.Addr, defaultPorts)...)
	}
	for _, raw := range cfg.FullAuto.Targets {
		add("", raw, prefetchPort(raw, defaultPorts)...)
	}
	for i := range cfg.Jobs {
		j := &cfg.Jobs[i]
		add(j.Target.Host, j.Target.Addr, prefetchPort(j.Target.Addr, defaultPorts)...)
	}
	return out
}

func prefetchHost(rawHost, rawAddr string) string {
	host := strings.TrimSpace(rawHost)
	if host == "" && rawAddr != "" {
		if h, _, err := net.SplitHostPort(rawAddr); err == nil {
			host = h
		} else {
			host = rawAddr
		}
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

func prefetchPort(addr string, fallback []int) []int {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			return []int{n}
		}
	}
	return fallback
}

// onlyRemoteDNS reports a run where every configured proxy resolves names at
// the proxy itself. A mixed pool still benefits from local warming.
func onlyRemoteDNS(proxies []*omnislash.Proxy, transport *omnislash.Config) bool {
	checked := 0
	for _, p := range proxies {
		if p == nil {
			continue
		}
		checked++
		switch strings.ToLower(p.Scheme) {
		case "socks5", "socks5h":
		default:
			return false
		}
	}
	if checked == 0 {
		return transport != nil && strings.HasPrefix(strings.ToLower(transport.DefaultScheme), "socks5")
	}
	return true
}
