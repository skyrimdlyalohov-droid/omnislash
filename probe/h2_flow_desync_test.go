package probe

import "testing"

func TestH2FlowDesyncProbe_NameAndDefaults(t *testing.T) {
	p := &H2FlowDesyncProbe{}
	if p.Name() != "h2-flow-desync" { t.Fatal(p.Name()) }
	if p.mode() != "window-stall" { t.Fatal(p.mode()) }
	if p.attempts() != 2 { t.Fatal(p.attempts()) }
}
