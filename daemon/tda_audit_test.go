package daemon

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/skyrimdlyalohov-droid/omnislash"
	"github.com/skyrimdlyalohov-droid/omnislash/probe"
)

func TestRecordAttemptPromotesTDASummaryToAuditAndStats(t *testing.T) {
	var audit bytes.Buffer
	d := &Daemon{now: time.Now, audit: &audit}
	summary := &omnislash.TDASummary{Beta1: 1, MaxPersistence: 37, Samples: 12}
	res := &probe.Result{TDASummary: summary}
	job := &JobConfig{Name: "lab", Target: TargetConfig{Addr: "127.0.0.1:80"}}
	d.record(job, 1, res, nil, true)

	var rec Record
	if err := json.Unmarshal(audit.Bytes(), &rec); err != nil {
		t.Fatalf("audit line is not JSON: %v", err)
	}
	if rec.TDASummary == nil || rec.TDASummary.Beta1 != 1 || rec.TDASummary.MaxPersistence != 37 {
		t.Fatalf("audit tda_summary missing: %+v", rec.TDASummary)
	}
	if got := d.LatestTDA(); got == nil || got.Beta1 != 1 {
		t.Fatalf("LatestTDA = %+v", got)
	}
}
