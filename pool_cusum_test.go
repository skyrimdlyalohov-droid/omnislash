package omnislash

import (
	"testing"
	"time"
)

func TestCUSUMAccumulatesOnlySustainedDrift(t *testing.T) {
	c := NewCUSUM(100, 10, 50)
	for i := 0; i < 4; i++ {
		if c.Observe(100) {
			t.Fatalf("in-control sample tripped CUSUM at %d", i+1)
		}
	}
	if c.Value() != 0 {
		t.Fatalf("in-control accumulator = %.3f, want 0", c.Value())
	}
	for i := 1; i < 5; i++ {
		if c.Observe(120) {
			t.Fatalf("drift tripped too early at sample %d (S=%.3f)", i, c.Value()+10)
		}
	}
	if !c.Observe(120) {
		t.Fatalf("sustained 20ms drift did not trip: S=%.3f", c.Value())
	}
	if c.Trips() != 1 || c.Value() != 0 {
		t.Fatalf("trip state = %d/%0.3f, want 1/0 (re-armed)", c.Trips(), c.Value())
	}
	c.Observe(100)
	c.Reset()
	if c.Value() != 0 || c.Peak() != 0 || c.Trips() != 1 {
		t.Fatalf("reset state = %+v", c)
	}
}

func TestCUSUMTrackerRollingBaselineAndFailureIndicator(t *testing.T) {
	c := NewCUSUMTracker(100, 10, 50)
	// A permanently slower but stable proxy becomes the new normal.
	for i := 0; i < 100; i++ {
		c.Observe(105)
	}
	if baseline := c.Baseline(); baseline < 103 || baseline > 105 {
		t.Fatalf("rolling baseline = %.3f, want it to move towards 105", baseline)
	}
	if c.Trips() != 0 {
		t.Fatalf("stable slower stream must not trip, got %d trips", c.Trips())
	}
	for i := 0; i < 4; i++ {
		if c.Observe(125) {
			t.Fatalf("new drift tripped too early at %d", i+1)
		}
	}
	if !c.Observe(125) {
		t.Fatalf("new drift was not detected against rolling baseline: S=%.3f", c.Value())
	}

	f := NewCUSUMTracker(0, 0.1, 3.5)
	for i := 0; i < 5; i++ {
		if f.ObserveFailure(false) {
			t.Fatalf("no failures tripped indicator at %d", i+1)
		}
	}
	for i := 0; i < 6; i++ {
		if got := f.ObserveFailure(true); got != (i == 3) {
			t.Fatalf("failure indicator at %d = %v", i+1, got)
		}
	}
	if f.FailureScore() != 1 {
		t.Fatalf("failure score = %.1f, want 1", f.FailureScore())
	}
}

func TestProxyCUSUMTriggersSoftCooldown(t *testing.T) {
	pr, err := NewProxy("http://127.0.0.1:8080", "http")
	if err != nil {
		t.Fatal(err)
	}
	pr.configureCUSUM(CooldownConfig{
		CUSUMDelta:     Duration(10 * time.Millisecond),
		CUSUMThreshold: Duration(50 * time.Millisecond),
		CUSUMCooldown:  Duration(time.Minute),
	})
	now := time.Now()
	pr.markSuccess(now, 100*time.Millisecond) // sets mu0
	for i := 0; i < 4; i++ {
		pr.markSuccess(now, 120*time.Millisecond)
		if s := pr.stats(now); s.InCooldown {
			t.Fatalf("premature cooldown after %d drifting samples: %+v", i+1, s)
		}
	}
	pr.markSuccess(now, 120*time.Millisecond) // S reaches 50
	s := pr.stats(now)
	if !s.InCooldown {
		t.Fatalf("CUSUM did not cool the drifting proxy down: %+v", s)
	}
	if s.CUSUMTrips != 1 || s.CUSUMThreshold != 50 {
		t.Fatalf("CUSUM stats = trips %d threshold %.1f", s.CUSUMTrips, s.CUSUMThreshold)
	}
	if want := now.Add(time.Minute); !s.CooldownUntil.Equal(want) {
		t.Fatalf("cooldown until = %v, want %v", s.CooldownUntil, want)
	}
	if s.Alive != true {
		t.Fatal("soft cooldown must not mark the proxy dead; a later success still clears it")
	}
}

func TestCUSUMDefaultsAndConfigValidation(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Cooldown.CUSUMDelta <= 0 || cfg.Cooldown.CUSUMThreshold <= 0 || cfg.Cooldown.CUSUMCooldown <= 0 {
		t.Fatalf("CUSUM defaults missing: %+v", cfg.Cooldown)
	}
	cfg.Cooldown.CUSUMThreshold = -1
	if err := cfg.Validate(); err == nil {
		t.Fatal("negative CUSUM threshold must be rejected")
	}
}
