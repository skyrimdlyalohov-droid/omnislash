package probe

import (
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

func TestRecordTargetSafetyFeedsBlockStatus(t *testing.T) {
	cfg := omnislash.DefaultConfig()
	cfg.AllowDirect = false
	cfg.Scope.Enabled = false
	cfg.Safety.Enabled = true
	cfg.Safety.TargetCooldown = omnislash.TargetCooldownConfig{
		Enabled:            true,
		Statuses:           []int{429},
		Threshold:          1,
		Window:             omnislash.Duration(time.Minute),
		Cooldown:           omnislash.Duration(time.Minute),
		MinDistinctProxies: 1,
	}
	pr, err := omnislash.NewProxy("socks5://127.0.0.1:1080", "socks5")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := omnislash.NewPool(&cfg, []*omnislash.Proxy{pr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer := omnislash.NewDialer(pool, nil)

	res := &Result{Responses: []Response{
		{Status: 200},
		{Status: 429},
		{Status: 200},
	}}
	RecordTargetSafety(dialer, Target{Host: "example.com", Addr: "example.com:443"}, pr, res)

	if _, cooling := dialer.TargetCooling("example.com"); !cooling {
		t.Fatal("a 429 followed by 200 must still cool the target down")
	}
}

func TestRecordTargetSafetyIgnoresNonBlockingResponse(t *testing.T) {
	cfg := omnislash.DefaultConfig()
	cfg.AllowDirect = false
	cfg.Scope.Enabled = false
	cfg.Safety.Enabled = true
	cfg.Safety.TargetCooldown = omnislash.TargetCooldownConfig{
		Enabled:            true,
		Statuses:           []int{429},
		Threshold:          1,
		Window:             omnislash.Duration(time.Minute),
		Cooldown:           omnislash.Duration(time.Minute),
		MinDistinctProxies: 1,
	}
	pr, err := omnislash.NewProxy("socks5://127.0.0.1:1080", "socks5")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := omnislash.NewPool(&cfg, []*omnislash.Proxy{pr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer := omnislash.NewDialer(pool, nil)

	RecordTargetSafety(dialer, Target{Host: "example.com", Addr: "example.com:443"}, pr,
		&Result{Responses: []Response{{Status: 200}}})

	if _, cooling := dialer.TargetCooling("example.com"); cooling {
		t.Fatal("a plain 200 must not cool the target down")
	}
}
