package probe

import (
	"reflect"
	"testing"
)

func TestStubbornSetFilterReducesCommutingPermutations(t *testing.T) {
	actions := []StubbornAction{
		{Kind: "header", Key: "x-a", Index: 0},
		{Kind: "header", Key: "x-b", Index: 1},
		{Kind: "header", Key: "x-c", Index: 2},
		{Kind: "header", Key: "x-d", Index: 3},
	}
	filter := NewStubbornSetFilter("content-length")
	representatives := filter.ReducePermutations(actions, 0)
	if len(representatives) != 1 {
		t.Fatalf("four commuting headers must collapse to one class, got %d", len(representatives))
	}
	want := []string{"x-a", "x-b", "x-c", "x-d"}
	for i, action := range representatives[0] {
		if action.Key != want[i] {
			t.Fatalf("canonical order %d = %q, want %q", i, action.Key, want[i])
		}
	}

	// A stubborn barrier splits the run: its position is observable, so the
	// classes multiply but independent headers on each side still collapse.
	barrier := append([]StubbornAction(nil), actions[:2]...)
	barrier = append(barrier, StubbornAction{Kind: "framing", Key: "content-length", Index: 2})
	barrier = append(barrier, actions[2:]...)
	if got := len(filter.ReducePermutations(barrier, 0)); got != 16 {
		t.Fatalf("barrier must leave one class per side subset (2^4), got %d", got)
	}
}

func TestStubbornHeaderNamesAreOrderIndependent(t *testing.T) {
	first := stubbornHeaderNames([]string{"X-Zeta", "X-Alpha", "X-Mid", "X-Beta"})
	second := stubbornHeaderNames([]string{"X-Beta", "X-Mid", "X-Zeta", "X-Alpha"})
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("equivalent header orders produced different plans: %v vs %v", first, second)
	}
	withBarrier := stubbornHeaderNames([]string{"X-Zeta", "X-Mid", "Cache-Control", "X-Alpha", "X-Beta"})
	reordered := stubbornHeaderNames([]string{"X-Mid", "X-Zeta", "Cache-Control", "X-Beta", "X-Alpha"})
	if !reflect.DeepEqual(withBarrier, reordered) {
		t.Fatalf("commuting sides of a barrier must collapse: %v vs %v", withBarrier, reordered)
	}
}
