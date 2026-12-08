package probe

import (
	"testing"

	"golang.org/x/net/http2"
)

func TestH2FlowDesyncProbe_NameAndDefaults(t *testing.T) {
	p := &H2FlowDesyncProbe{}
	if p.Name() != "h2-flow-desync" {
		t.Fatal(p.Name())
	}
	if p.mode() != "window-stall" {
		t.Fatal(p.mode())
	}
	if p.attempts() != 2 {
		t.Fatal(p.attempts())
	}
}

func TestH2FlowDesyncProbe_SettingsJitterMode(t *testing.T) {
	p := &H2FlowDesyncProbe{Mode: "settings_jitter"}
	if p.mode() != "settings-jitter" {
		t.Fatalf("mode = %q", p.mode())
	}
	if err := p.validateMode(p.mode()); err != nil {
		t.Fatal(err)
	}
	if err := p.validateMode("bogus"); err == nil {
		t.Fatal("expected unsupported mode to be rejected")
	}
	first, second := jitterSettings()
	if len(first) == 0 || len(second) == 0 {
		t.Fatal("empty settings frames")
	}
	if first[0].ID != http2.SettingInitialWindowSize || first[0].Val != 0 {
		t.Fatalf("first frame = %+v", first)
	}
	if second[0].ID != http2.SettingInitialWindowSize || second[0].Val != 65535 {
		t.Fatalf("second frame = %+v", second)
	}
}
