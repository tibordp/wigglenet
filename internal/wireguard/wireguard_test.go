package wireguard

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tibordp/wigglenet/internal/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"k8s.io/klog/v2/ktesting"
)

func parseKey(s string) wgtypes.Key {
	key, _ := wgtypes.ParseKey(s)
	return key
}

func parseCIDR(cidr string) net.IPNet {
	_, c, _ := net.ParseCIDR(cidr)
	return *c
}

func parsePrefix(cidr string) netip.Prefix {
	p, _ := netip.ParsePrefix(cidr)
	return p
}

func TestCreateChangesetNoChange(t *testing.T) {
	existingPeers := []wgtypes.Peer{
		{
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
			},
		},
	}

	desiredPeers := []Peer{
		{
			Endpoint: netip.MustParseAddr("192.168.0.1"),
			PodCIDRs: []netip.Prefix{
				parsePrefix("192.168.0.0/24"),
				parsePrefix("2001:db8:0:1::/64"),
			},
			NodeCIDRs: []netip.Prefix{},
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
		},
	}

	logger, ctx := ktesting.NewTestContext(t)
	_ = ctx
	actual := createPeerChangeset(logger, existingPeers, desiredPeers, wgtypes.Key{})

	assert.Len(t, actual, 0)
}

func TestCreateChangesetNoChangeReorderedAllowedIPs(t *testing.T) {
	// The existing peer carries the same AllowedIPs as desired, but in a
	// different order and split differently across the Pod/Node CIDR buckets.
	// peerNeedsUpdate compares them as a set, so this must produce no changeset;
	// a positional comparison would have reported a spurious update.
	existingPeers := []wgtypes.Peer{
		{
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs: []net.IPNet{
				parseCIDR("2001:db8:0:1::/64"),
				parseCIDR("192.168.0.5/32"),
				parseCIDR("192.168.0.0/24"),
			},
		},
	}

	desiredPeers := []Peer{
		{
			Endpoint: netip.MustParseAddr("192.168.0.1"),
			PodCIDRs: []netip.Prefix{
				parsePrefix("192.168.0.0/24"),
				parsePrefix("2001:db8:0:1::/64"),
			},
			NodeCIDRs: []netip.Prefix{
				parsePrefix("192.168.0.5/32"),
			},
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
		},
	}

	logger, _ := ktesting.NewTestContext(t)
	actual := createPeerChangeset(logger, existingPeers, desiredPeers, wgtypes.Key{})
	assert.Len(t, actual, 0, "reordered but identical AllowedIPs should not trigger an update")
}

func TestCreateChangesetAdd(t *testing.T) {
	existingPeers := []wgtypes.Peer{
		{
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
			},
		},
	}

	desiredPeers := []Peer{
		{
			Endpoint: netip.MustParseAddr("192.168.0.1"),
			PodCIDRs: []netip.Prefix{
				parsePrefix("192.168.0.0/24"),
				parsePrefix("2001:db8:0:1::/64"),
			},
			NodeCIDRs: []netip.Prefix{},
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
		},

		{
			Endpoint: netip.MustParseAddr("192.168.1.1"),
			PodCIDRs: []netip.Prefix{
				parsePrefix("192.168.1.0/24"),
				parsePrefix("2001:db8:0:2::/64"),
			},
			NodeCIDRs: []netip.Prefix{},
			PublicKey: parseKey("oFFVKLsHSZ5BFTLdKxubHnvprQ5jdssnaW6nzaQMrGY="),
		},
	}

	expected := []wgtypes.PeerConfig{
		{
			PublicKey:         parseKey("oFFVKLsHSZ5BFTLdKxubHnvprQ5jdssnaW6nzaQMrGY="),
			Remove:            false,
			UpdateOnly:        false,
			Endpoint:          &net.UDPAddr{IP: net.IP{192, 168, 1, 1}, Port: 24601},
			ReplaceAllowedIPs: false,
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.1.0/24"),
				parseCIDR("2001:db8:0:2::/64"),
			},
			PresharedKey:                &wgtypes.Key{}, // always set: zero removes a key
			PersistentKeepaliveInterval: nil,
		},
	}

	logger, ctx := ktesting.NewTestContext(t)
	_ = ctx
	actual := createPeerChangeset(logger, existingPeers, desiredPeers, wgtypes.Key{})

	assert.Equal(t, expected, actual)
}

func TestCreateChangesetRemove(t *testing.T) {
	existingPeers := []wgtypes.Peer{
		{
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
			},
		},
	}

	desiredPeers := []Peer{}

	expected := []wgtypes.PeerConfig{
		{
			PublicKey:         parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Remove:            true,
			UpdateOnly:        false,
			Endpoint:          &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			ReplaceAllowedIPs: true,
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
			},
			PresharedKey:                &wgtypes.Key{}, // always set: zero removes a key
			PersistentKeepaliveInterval: nil,
		},
	}

	logger, ctx := ktesting.NewTestContext(t)
	_ = ctx
	actual := createPeerChangeset(logger, existingPeers, desiredPeers, wgtypes.Key{})

	assert.Equal(t, expected, actual)
}

func TestCreateChangesetUpdate(t *testing.T) {
	existingPeers := []wgtypes.Peer{
		{
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Endpoint:  &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
			},
		},
	}

	desiredPeers := []Peer{
		{
			Endpoint: netip.MustParseAddr("192.168.0.1"),
			PodCIDRs: []netip.Prefix{
				parsePrefix("192.168.0.0/24"),
				parsePrefix("2001:db8:0:1::/64"),
			},
			NodeCIDRs: []netip.Prefix{
				parsePrefix("2001:db8:1::1/128"),
			},
			PublicKey: parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
		},
	}

	expected := []wgtypes.PeerConfig{
		{
			PublicKey:         parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg="),
			Remove:            false,
			UpdateOnly:        true,
			Endpoint:          &net.UDPAddr{IP: net.IP{192, 168, 0, 1}, Port: 24601},
			ReplaceAllowedIPs: true,
			AllowedIPs: []net.IPNet{
				parseCIDR("192.168.0.0/24"),
				parseCIDR("2001:db8:0:1::/64"),
				parseCIDR("2001:db8:1::1/128"),
			},
			PresharedKey:                &wgtypes.Key{}, // always set: zero removes a key
			PersistentKeepaliveInterval: nil,
		},
	}

	logger, ctx := ktesting.NewTestContext(t)
	_ = ctx
	actual := createPeerChangeset(logger, existingPeers, desiredPeers, wgtypes.Key{})

	assert.Equal(t, expected, actual)
}

func TestCreateChangesetPresharedKey(t *testing.T) {
	logger, _ := ktesting.NewTestContext(t)
	publicKey := parseKey("2H+7wEq3SZOfPjNuoWatIUZnHIeR6SEiv5BiJmSJqEg=")
	psk := wgtypes.Key{1, 2, 3}
	existing := func(presharedKey wgtypes.Key) []wgtypes.Peer {
		return []wgtypes.Peer{{
			PublicKey:    publicKey,
			PresharedKey: presharedKey,
			Endpoint:     &net.UDPAddr{IP: net.ParseIP("192.168.0.1"), Port: 24601},
			AllowedIPs:   []net.IPNet{parseCIDR("192.168.0.0/24")},
		}}
	}
	desired := []Peer{{
		Endpoint:  netip.MustParseAddr("192.168.0.1"),
		PodCIDRs:  []netip.Prefix{parsePrefix("192.168.0.0/24")},
		PublicKey: publicKey,
	}}

	for _, tc := range []struct {
		name          string
		before, after wgtypes.Key
	}{
		{"added", wgtypes.Key{}, psk},
		{"changed", wgtypes.Key{9}, psk},
		{"removed", psk, wgtypes.Key{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			actual := createPeerChangeset(logger, existing(tc.before), desired, tc.after)
			if assert.Len(t, actual, 1) {
				assert.True(t, actual[0].UpdateOnly)
				assert.Equal(t, &tc.after, actual[0].PresharedKey)
			}
		})
	}

	// Unchanged: nothing to do
	assert.Empty(t, createPeerChangeset(logger, existing(psk), desired, psk))
}

func TestLoadPresharedKey(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)
	orig := config.PSKFilename
	defer func() { config.PSKFilename = orig }()
	config.PSKFilename = filepath.Join(t.TempDir(), "psk")

	// Missing: none
	key, err := loadPresharedKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, wgtypes.Key{}, key)

	// As from `wg genpsk`, with a trailing newline
	require.NoError(t, os.WriteFile(config.PSKFilename, []byte("GT/wOHVsJL7I3AkH3hMkt7ejr4NlFm8SlYRtRZ7EUso=\n"), 0600))
	key, err = loadPresharedKey(ctx)
	require.NoError(t, err)
	assert.Equal(t, "GT/wOHVsJL7I3AkH3hMkt7ejr4NlFm8SlYRtRZ7EUso=", key.String())

	// Invalid: an error, rather than silently running without it
	require.NoError(t, os.WriteFile(config.PSKFilename, []byte("garbage"), 0600))
	_, err = loadPresharedKey(ctx)
	assert.Error(t, err)
}

func TestDesiredRoutes(t *testing.T) {
	origTable := config.RoutingTable
	defer func() { config.RoutingTable = origTable }()
	config.RoutingTable = 24601

	local := []netip.Addr{netip.MustParseAddr("2001:db8:1:1::1"), netip.MustParseAddr("10.96.1.1")}
	peers := []netip.Prefix{netip.MustParsePrefix("2001:db8:2:1::/80"), netip.MustParsePrefix("10.96.2.0/24")}

	for _, tc := range []struct {
		name             string
		symmetric        map[int]bool
		v6Table, v4Table int
	}{
		{"disabled", map[int]bool{}, unix.RT_TABLE_MAIN, unix.RT_TABLE_MAIN},
		{"both families", map[int]bool{netlink.FAMILY_V4: true, netlink.FAMILY_V6: true}, 24601, 24601},
		{"IPv6 only", map[int]bool{netlink.FAMILY_V6: true}, 24601, unix.RT_TABLE_MAIN},
	} {
		got := desiredRoutes(local, peers, tc.symmetric)
		want := map[routeKey]netlink.Scope{
			{Table: tc.v6Table, Prefix: peers[0]}:                                             netlink.SCOPE_UNIVERSE,
			{Table: tc.v4Table, Prefix: peers[1]}:                                             netlink.SCOPE_UNIVERSE,
			{Table: unix.RT_TABLE_MAIN, Prefix: netip.MustParsePrefix("2001:db8:1:1::1/128")}: netlink.SCOPE_HOST,
			{Table: unix.RT_TABLE_MAIN, Prefix: netip.MustParsePrefix("10.96.1.1/32")}:        netlink.SCOPE_HOST,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, want)
		}
	}
}

func TestSymmetricFamilies(t *testing.T) {
	origSymmetric, origFirewallOnly := config.SymmetricRouting, config.FirewallOnly
	origNativeV4, origNativeV6 := config.NativeRoutingIPv4, config.NativeRoutingIPv6
	defer func() {
		config.SymmetricRouting, config.FirewallOnly = origSymmetric, origFirewallOnly
		config.NativeRoutingIPv4, config.NativeRoutingIPv6 = origNativeV4, origNativeV6
		config.NativeRouting = origNativeV4 && origNativeV6
	}()
	config.FirewallOnly = false

	v4 := netip.MustParseAddr("10.96.1.1")
	v6 := netip.MustParseAddr("2001:db8:1:1::1")
	peers4 := []netip.Prefix{netip.MustParsePrefix("10.96.2.0/24")}
	peers6 := []netip.Prefix{netip.MustParsePrefix("2001:db8:1:2::/64")}
	dualPeers := append(slices.Clone(peers4), peers6...)
	both := map[int]bool{netlink.FAMILY_V4: true, netlink.FAMILY_V6: true}
	for _, tc := range []struct {
		name               string
		symmetric          bool
		nativeV4, nativeV6 bool
		addresses          []netip.Addr
		peers              []netip.Prefix
		want               map[int]bool
	}{
		{"disabled", false, false, false, []netip.Addr{v4, v6}, dualPeers, map[int]bool{}},
		{"dual-stack", true, false, false, []netip.Addr{v4, v6}, dualPeers, both},
		// An IPv4-only cluster never touches IPv6 rules (IPv6 may be disabled)
		{"IPv4-only cluster", true, false, false, []netip.Addr{v4}, peers4, map[int]bool{netlink.FAMILY_V4: true}},
		// A node without IPv6 pods (e.g. control plane) still gets replies
		// to other nodes' IPv6 pods right
		{"node without IPv6 pods", true, false, false, []netip.Addr{v4}, dualPeers, both},
		{"single node", true, false, false, []netip.Addr{v4, v6}, nil, both},
		{"IPv4 natively routed", true, true, false, []netip.Addr{v4, v6}, dualPeers, map[int]bool{netlink.FAMILY_V6: true}},
		{"both natively routed", true, true, true, []netip.Addr{v4, v6}, dualPeers, map[int]bool{}},
	} {
		config.SymmetricRouting = tc.symmetric
		config.NativeRoutingIPv4, config.NativeRoutingIPv6 = tc.nativeV4, tc.nativeV6
		config.NativeRouting = tc.nativeV4 && tc.nativeV6
		if got := symmetricFamilies(tc.addresses, tc.peers); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestDesiredRules(t *testing.T) {
	origTable, origMark, origPrio := config.RoutingTable, config.ReplyMark, config.RulePriority
	defer func() { config.RoutingTable, config.ReplyMark, config.RulePriority = origTable, origMark, origPrio }()
	config.RoutingTable, config.ReplyMark, config.RulePriority = 24601, 0x1000000, 31900

	if rules := desiredRules(map[int]bool{}); len(rules) != 0 {
		t.Fatalf("disabled: got %v", rules)
	}
	if rules := desiredRules(map[int]bool{netlink.FAMILY_V4: true}); len(rules) != 2 || rules[0].Family != netlink.FAMILY_V4 || rules[1].Family != netlink.FAMILY_V4 {
		t.Fatalf("IPv4 only: got %v", rules)
	}

	rules := desiredRules(map[int]bool{netlink.FAMILY_V4: true, netlink.FAMILY_V6: true})
	got := make([]ruleKey, 0, len(rules))
	for _, r := range rules {
		if r.Protocol != rtprotWigglenet {
			t.Errorf("rule %v is not tagged with rtprotWigglenet", r)
		}
		got = append(got, keyOfRule(r))
	}
	want := []ruleKey{
		{Family: netlink.FAMILY_V4, Priority: 31900, Table: unix.RT_TABLE_MAIN, Mark: 0x1000000, Mask: 0x1000000},
		{Family: netlink.FAMILY_V4, Priority: 31901, Table: 24601},
		{Family: netlink.FAMILY_V6, Priority: 31900, Table: unix.RT_TABLE_MAIN, Mark: 0x1000000, Mask: 0x1000000},
		{Family: netlink.FAMILY_V6, Priority: 31901, Table: 24601},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// The mark rule must come first and both must precede the main table
	if !(rules[0].Priority < rules[1].Priority && rules[1].Priority < 32766) {
		t.Errorf("unexpected priorities: %d, %d", rules[0].Priority, rules[1].Priority)
	}
}

func TestStaleTables(t *testing.T) {
	origTable := config.RoutingTable
	defer func() { config.RoutingTable = origTable }()
	config.RoutingTable = 24601

	rule := func(table int) netlink.Rule {
		r := netlink.NewRule()
		r.Table = table
		return *r
	}
	// The previous ROUTING_TABLE, once, but never the current one or the
	// kernel's (the mark rule looks up main)
	got := staleTables([]netlink.Rule{
		rule(unix.RT_TABLE_MAIN), rule(1000), rule(1000), rule(24601), rule(unix.RT_TABLE_LOCAL), rule(500),
	})
	if want := []int{500, 1000}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
