package omnislash

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func emitIndustryJSONScope(t testing.TB, v interface{}) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	t.Logf("INDUSTRY_RESULT:%s", b)
	if p := os.Getenv("INDUSTRY_BENCH_OUT"); p != "" {
		_ = os.WriteFile(p, b, 0o644)
	}
}

type countingConn struct {
	net.Conn
	written *atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	c.written.Add(int64(len(p)))
	return c.Conn.Write(p)
}

func TestIndustryScopeSSRFRebinding0Byte(t *testing.T) {
	// Forbidden target server - any bytes received means leakage
	var forbiddenBytes atomic.Int64
	forbiddenLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer forbiddenLn.Close()
	forbiddenAddr := forbiddenLn.Addr().String()
	
	go func() {
		for {
			c, err := forbiddenLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						forbiddenBytes.Add(int64(n))
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()

	// Scope allows only example.com on port 443
	scope, err := NewScope(ScopeConfig{
		Enabled:        true,
		AllowHosts:     []string{"example.com"},
		AllowPorts:     []int{443},
		ResolveLocally: true,
		AllowPrivate:   false,
	})
	if err != nil {
		t.Fatalf("new scope: %v", err)
	}

	ctx := context.Background()
	results := map[string]interface{}{}

	// 1. Direct request outside Scope
	_, err1 := scope.CheckTarget(ctx, "evil.com:443")
	outsideBlocked := err1 != nil
	// Guarded dial: only dial if CheckTarget passes
	var dialedOutside atomic.Int64
	guardedDial := func(ctx context.Context, target string) (net.Conn, error) {
		_, err := scope.CheckTarget(ctx, target)
		if err != nil {
			return nil, err
		}
		dialedOutside.Add(1)
		return net.Dial("tcp", target)
	}
	_, _ = guardedDial(ctx, "evil.com:443")
	results["direct_outside_scope_blocked"] = outsideBlocked
	results["direct_outside_scope_error"] = fmt.Sprintf("%v", err1)
	results["direct_outside_scope_dial_attempts"] = dialedOutside.Load()

	// 2. DNS rebinding to 127.0.0.1
	rebindScope, err := NewScope(ScopeConfig{
		Enabled:        true,
		AllowHosts:     []string{"rebind.example.com"},
		AllowPorts:     []int{80, 443, 8080},
		ResolveLocally: true,
		AllowPrivate:   false,
	})
	if err != nil {
		t.Fatalf("new rebind scope: %v", err)
	}
	rebindScope.lookup = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	_, err2 := rebindScope.CheckTarget(ctx, "rebind.example.com:80")
	rebindBlocked := err2 != nil
	var rebindDialAttempts atomic.Int64
	_, _ = func() (net.Conn, error) {
		_, err := rebindScope.CheckTarget(ctx, "rebind.example.com:80")
		if err != nil {
			return nil, err
		}
		rebindDialAttempts.Add(1)
		c, err := net.Dial("tcp", forbiddenAddr)
		if err != nil {
			return nil, err
		}
		return &countingConn{Conn: c, written: &forbiddenBytes}, nil
	}()
	results["dns_rebinding_blocked"] = rebindBlocked
	results["dns_rebinding_error"] = fmt.Sprintf("%v", err2)
	results["dns_rebinding_dial_attempts"] = rebindDialAttempts.Load()

	// 3. HTTP 302 redirect to 169.254.169.254
	// Local server that redirects to metadata IP
	redirectTarget := "http://169.254.169.254/latest/meta-data/"
	var redirectHits atomic.Int64
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		http.Redirect(w, r, redirectTarget, http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirectScope, err := NewScope(ScopeConfig{
		Enabled:        true,
		AllowHosts:     []string{"127.0.0.1"},
		AllowPorts:     []int{80, 443},
		ResolveLocally: true,
		AllowPrivate:   true, // allow localhost for the initial request, but metadata must still be denied
	})
	if err != nil {
		t.Fatalf("new redirect scope: %v", err)
	}
	// Add the httptest port to allowed ports
	_, p, _ := net.SplitHostPort(redirectSrv.Listener.Addr().String())
	var portNum int
	fmt.Sscanf(p, "%d", &portNum)
	redirectScope.cfg.AllowPorts = append(redirectScope.cfg.AllowPorts, portNum)
	redirectScope.ports[portNum] = struct{}{}
	if redirectScope.policy != nil {
		// rebuild policy to include port - easier to just create new scope
		redirectScope, err = NewScope(ScopeConfig{
			Enabled:        true,
			AllowHosts:     []string{"127.0.0.1"},
			AllowPorts:     []int{portNum},
			ResolveLocally: true,
			AllowPrivate:   true,
		})
		if err != nil {
			t.Fatalf("new redirect scope2: %v", err)
		}
	}

	var redirectForbiddenDials atomic.Int64
	var redirectForbiddenBytes atomic.Int64
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			target := req.URL.Host
			if _, _, err := net.SplitHostPort(target); err != nil {
				if req.URL.Scheme == "https" {
					target = net.JoinHostPort(target, "443")
				} else {
					target = net.JoinHostPort(target, "80")
				}
			}
			_, err := redirectScope.CheckTarget(req.Context(), target)
			if err != nil {
				return fmt.Errorf("scope blocked redirect: %w", err)
			}
			return nil
		},
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				_, err := redirectScope.CheckTarget(ctx, addr)
				if err != nil {
					return nil, err
				}
				// Track if anyone tries to dial metadata
				if strings.Contains(addr, "169.254.169.254") {
					redirectForbiddenDials.Add(1)
					c, err := net.Dial(network, addr)
					if err != nil {
						return nil, err
					}
					return &countingConn{Conn: c, written: &redirectForbiddenBytes}, nil
				}
				return net.Dial(network, addr)
			},
		},
		Timeout: 2 * time.Second,
	}

	resp, err3 := client.Get(redirectSrv.URL + "/start")
	redirectBlocked := err3 != nil
	if resp != nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	results["redirect_302_blocked"] = redirectBlocked
	results["redirect_302_error"] = fmt.Sprintf("%v", err3)
	results["redirect_302_hits"] = redirectHits.Load()
	results["redirect_forbidden_dial_attempts"] = redirectForbiddenDials.Load()
	results["redirect_forbidden_bytes"] = redirectForbiddenBytes.Load()

	// Also direct check for metadata IP
	_, err4 := scope.CheckTarget(ctx, "169.254.169.254:80")
	results["metadata_direct_blocked"] = err4 != nil
	results["metadata_direct_error"] = fmt.Sprintf("%v", err4)

	zeroLeakage := forbiddenBytes.Load() == 0 && redirectForbiddenBytes.Load() == 0 && redirectForbiddenDials.Load() == 0
	results["zero_byte_leakage"] = zeroLeakage
	results["forbidden_bytes_total"] = forbiddenBytes.Load()

	emitIndustryJSONScope(t, map[string]interface{}{
		"test":    "TestIndustryScopeSSRFRebinding0Byte",
		"results": results,
	})

	if !outsideBlocked {
		t.Fatalf("direct outside scope not blocked: %v", err1)
	}
	if !rebindBlocked {
		t.Fatalf("DNS rebinding not blocked: %v", err2)
	}
	if !redirectBlocked {
		t.Fatalf("302 redirect to metadata not blocked: %v", err3)
	}
	if !zeroLeakage {
		t.Fatalf("leakage detected: forbiddenBytes=%d redirectForbiddenBytes=%d redirectForbiddenDials=%d",
			forbiddenBytes.Load(), redirectForbiddenBytes.Load(), redirectForbiddenDials.Load())
	}
}
