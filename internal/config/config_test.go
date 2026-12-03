package config

import "testing"

func TestGetEnvOrDefaultUint32(t *testing.T) {
	for _, tc := range []struct {
		value string
		set   bool
		want  uint32
	}{
		{"", false, 7},
		{"0x1000000", true, 0x1000000},
		{"16777216", true, 0x1000000},
		{"0", true, 7},           // zero would disable marking: rejected
		{"0x100000000", true, 7}, // doesn't fit in 32 bits
		{"bogus", true, 7},
	} {
		if tc.set {
			t.Setenv("TEST_UINT32", tc.value)
		}
		if got := GetEnvOrDefaultUint32("TEST_UINT32", 7); got != tc.want {
			t.Errorf("%q: got %#x, want %#x", tc.value, got, tc.want)
		}
	}
}

func TestSymmetricRoutingActive(t *testing.T) {
	orig := []bool{SymmetricRouting, FirewallOnly, NativeRouting}
	defer func() { SymmetricRouting, FirewallOnly, NativeRouting = orig[0], orig[1], orig[2] }()

	for _, tc := range []struct {
		symmetric, firewallOnly, native, want bool
	}{
		{true, false, false, true},
		{false, false, false, false},
		{true, true, false, false},
		{true, false, true, false},
	} {
		SymmetricRouting, FirewallOnly, NativeRouting = tc.symmetric, tc.firewallOnly, tc.native
		if got := SymmetricRoutingActive(); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
}

func TestValidate(t *testing.T) {
	origTable, origPrio := RoutingTable, RulePriority
	defer func() { RoutingTable, RulePriority = origTable, origPrio }()
	// A variable, so that this compiles where int has 32 bits (where it
	// wraps to 0, which is rejected too)
	tooLarge := int64(1) << 32

	for _, tc := range []struct {
		table, priority int
		ok              bool
	}{
		{24601, 31900, true},
		{1, 1, true},
		{24601, 32764, true},
		{0, 31900, false}, // unspecified: matches every table when listing
		{-1, 31900, false},
		{253, 31900, false}, // default
		{254, 31900, false}, // main
		{255, 31900, false}, // local
		{int(tooLarge), 31900, false},
		{24601, 0, false},     // same as the local table's rule
		{24601, 32765, false}, // second rule would share the main table's priority
		{24601, 32766, false},
	} {
		RoutingTable, RulePriority = tc.table, tc.priority
		if err := Validate(); (err == nil) != tc.ok {
			t.Errorf("table %d, priority %d: got %v, want ok=%v", tc.table, tc.priority, err, tc.ok)
		}
	}
}
