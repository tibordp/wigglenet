package firewall

//go:generate mockery --all --exported

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/tibordp/wigglenet/internal/config"
	"github.com/tibordp/wigglenet/internal/firewall/mocks"
	"k8s.io/klog/v2/ktesting"
	"k8s.io/kubernetes/pkg/util/iptables"
)

func TestSyncFilterWithGlobalFiltering(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)
	// Save original values
	origFilterIPv6 := config.FilterIPv6
	defer func() { config.FilterIPv6 = origFilterIPv6 }()

	// Enable global IPv6 filtering for this test
	config.FilterIPv6 = true

	mockIptables := new(mocks.IpTables)
	manager := new(iptablesManager)

	mockIptables.On("EnsureChain", iptables.Table("filter"), iptables.Chain("WIGGLENET-FIREWALL")).Return(true, nil)

	mockIptables.On("EnsureRule", iptables.Prepend, iptables.Table("filter"), iptables.ChainForward,
		"-m",
		"comment",
		"--comment",
		"prevent direct ingress traffic to pods",
		"-j",
		"WIGGLENET-FIREWALL",
	).Return(true, nil)

	mockIptables.On("RestoreAll", []byte(`*filter
-F WIGGLENET-FIREWALL
:WIGGLENET-FIREWALL - [0:0]
-A WIGGLENET-FIREWALL -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-A WIGGLENET-FIREWALL -p ipv6-icmp -j RETURN
-A WIGGLENET-FIREWALL -s 2001:db8::/64 -j RETURN
-A WIGGLENET-FIREWALL -j DROP
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)

	cidr := netip.MustParsePrefix("2001:db8::/64")
	policyRules := []NetworkPolicyRule{} // Empty policy rules for basic test
	manager.syncFilterRules(ctx, mockIptables, []netip.Prefix{cidr}, policyRules, true, false)

	mockIptables.AssertExpectations(t)
}

func TestSyncFilterNetworkPolicyOnly(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)
	// Save original values
	origFilterIPv6 := config.FilterIPv6
	defer func() { config.FilterIPv6 = origFilterIPv6 }()

	// Disable global IPv6 filtering for this test
	config.FilterIPv6 = false

	mockIptables := new(mocks.IpTables)
	manager := new(iptablesManager)

	mockIptables.On("EnsureChain", iptables.Table("filter"), iptables.Chain("WIGGLENET-FIREWALL")).Return(true, nil)
	mockIptables.On("EnsureChain", iptables.Table("filter"), iptables.Chain("WIGGLENET-NETPOL")).Return(true, nil)
	mockIptables.On("EnsureChain", iptables.Table("filter"), iptables.Chain("WIGGLENET-NETPOL-EGR")).Return(true, nil)
	mockIptables.On("EnsureChain", iptables.Table("filter"), iptables.Chain("WIGGLENET-NETPOL-ING")).Return(true, nil)

	mockIptables.On("EnsureRule", iptables.Prepend, iptables.Table("filter"), iptables.ChainForward,
		"-m",
		"comment",
		"--comment",
		"NetworkPolicy enforcement",
		"-j",
		"WIGGLENET-NETPOL",
	).Return(true, nil)

	mockIptables.On("RestoreAll", []byte(`*filter
-F WIGGLENET-NETPOL
:WIGGLENET-NETPOL - [0:0]
-A WIGGLENET-NETPOL -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A WIGGLENET-NETPOL -p ipv6-icmp -j RETURN
-A WIGGLENET-NETPOL -j WIGGLENET-NETPOL-EGR
-A WIGGLENET-NETPOL -j WIGGLENET-NETPOL-ING
-A WIGGLENET-NETPOL -j RETURN
-F WIGGLENET-NETPOL-EGR
:WIGGLENET-NETPOL-EGR - [0:0]
-F WIGGLENET-NETPOL-ING
:WIGGLENET-NETPOL-ING - [0:0]
-A WIGGLENET-NETPOL-ING -d 2001:db8::1 -s 2001:db8::2 -j RETURN
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)

	// Create a simple NetworkPolicy rule with IPv6 addresses (no port rules)
	policyRules := []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("2001:db8::2")},
			Action:     "allow",
		},
	}

	cidr := netip.MustParsePrefix("2001:db8::/64")
	manager.syncFilterRules(ctx, mockIptables, []netip.Prefix{cidr}, policyRules, true, true)

	mockIptables.AssertExpectations(t)
}

func TestSyncNat(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)
	mockIptables := new(mocks.IpTables)
	manager := new(iptablesManager)

	mockIptables.On("EnsureChain", iptables.Table("nat"), iptables.Chain("WIGGLENET-MASQ")).Return(true, nil)
	mockIptables.On("EnsureRule", iptables.Append, iptables.Table("nat"), iptables.ChainPostrouting,
		"-m", "addrtype", "!", "--dst-type", "LOCAL", "-j", "WIGGLENET-MASQ",
		"-m", "comment",
		"--comment", "masquerade non-LOCAL traffic",
	).Return(true, nil)
	mockIptables.On("RestoreAll", []byte(`*nat
-F WIGGLENET-MASQ
:WIGGLENET-MASQ - [0:0]
-A WIGGLENET-MASQ -d 2001:db8::/64 -j RETURN
-A WIGGLENET-MASQ -j MASQUERADE
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)

	cidr := netip.MustParsePrefix("2001:db8::/64")
	manager.syncMasqueradeRules(ctx, mockIptables, []netip.Prefix{cidr})

	mockIptables.AssertExpectations(t)
}

// TestSyncRulesMasqueradeIPv4Only checks that the iptables backend keeps
// masquerading per-family: with only IPv4 masquerading enabled, ip6tables must
// not be touched at all (unlike the nftables backend, whose single `inet`
// table needs explicit family matches; see TestNftablesMasqueradeSingleFamily).
func TestSyncRulesMasqueradeIPv4Only(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)

	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origSymmetric := config.SymmetricRouting
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.SymmetricRouting = origSymmetric
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = true
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false
	// Covered by TestSyncRulesSymmetricRouting
	config.SymmetricRouting = false

	ip4 := new(mocks.IpTables)
	// Only the check for leftover symmetric routing chains: no masquerade
	// rules on IPv6.
	ip6 := new(mocks.IpTables)
	expectNoReplyMarkChains(ip4)
	expectNoReplyMarkChains(ip6)

	ip4.On("EnsureChain", iptables.Table("nat"), iptables.Chain("WIGGLENET-MASQ")).Return(true, nil)
	ip4.On("EnsureRule", iptables.Append, iptables.Table("nat"), iptables.ChainPostrouting,
		"-m", "addrtype", "!", "--dst-type", "LOCAL", "-j", "WIGGLENET-MASQ",
		"-m", "comment",
		"--comment", "masquerade non-LOCAL traffic",
	).Return(true, nil)
	ip4.On("RestoreAll", []byte(`*nat
-F WIGGLENET-MASQ
:WIGGLENET-MASQ - [0:0]
-A WIGGLENET-MASQ -d 10.0.0.0/24 -j RETURN
-A WIGGLENET-MASQ -j MASQUERADE
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)

	manager := &iptablesManager{
		ip4tables: ip4,
		ip6tables: ip6,
		currentPodCIDRs: []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/24"),
			netip.MustParsePrefix("2001:db8::/64"),
		},
	}

	if err := manager.syncRules(ctx); err != nil {
		t.Fatalf("syncRules: %v", err)
	}

	ip4.AssertExpectations(t)
	ip6.AssertExpectations(t)
}

// TestSyncFilterNetworkPolicyDenyAfterAllow is a regression test: default-deny
// DROP rules must be written after all allow (RETURN) rules in each sub-chain,
// regardless of the order the policy rules arrive in. Previously the iptables
// backend wrote rules in input order and was only correct because the
// networkpolicy controller happens to sort "allow" before "deny".
func TestSyncFilterNetworkPolicyDenyAfterAllow(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)
	origFilterIPv4 := config.FilterIPv4
	defer func() { config.FilterIPv4 = origFilterIPv4 }()
	config.FilterIPv4 = false

	mockIptables := new(mocks.IpTables)
	manager := new(iptablesManager)

	mockIptables.On("EnsureChain", iptables.Table("filter"), mock.Anything).Return(true, nil)
	mockIptables.On("EnsureRule", iptables.Prepend, iptables.Table("filter"), iptables.ChainForward,
		"-m", "comment", "--comment", "NetworkPolicy enforcement", "-j", "WIGGLENET-NETPOL",
	).Return(true, nil)
	mockIptables.On("RestoreAll", []byte(`*filter
-F WIGGLENET-NETPOL
:WIGGLENET-NETPOL - [0:0]
-A WIGGLENET-NETPOL -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A WIGGLENET-NETPOL -j WIGGLENET-NETPOL-EGR
-A WIGGLENET-NETPOL -j WIGGLENET-NETPOL-ING
-A WIGGLENET-NETPOL -j RETURN
-F WIGGLENET-NETPOL-EGR
:WIGGLENET-NETPOL-EGR - [0:0]
-F WIGGLENET-NETPOL-ING
:WIGGLENET-NETPOL-ING - [0:0]
-A WIGGLENET-NETPOL-ING -d 10.0.0.1 -s 10.0.0.2 -j RETURN
-A WIGGLENET-NETPOL-EGR -s 10.0.0.1 -d 10.0.0.3 -j RETURN
-A WIGGLENET-NETPOL-ING -d 10.0.0.1 -j DROP
-A WIGGLENET-NETPOL-EGR -s 10.0.0.1 -j DROP
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)

	pod := netip.MustParseAddr("10.0.0.1")
	// Deny rules deliberately come first.
	policyRules := []NetworkPolicyRule{
		{Direction: "ingress", PodIPs: []netip.Addr{pod}, Action: "deny"},
		{Direction: "egress", PodIPs: []netip.Addr{pod}, Action: "deny"},
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{pod},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			Action:     "allow",
		},
		{
			Direction:  "egress",
			PodIPs:     []netip.Addr{pod},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.3")},
			Action:     "allow",
		},
	}

	err := manager.syncFilterRules(ctx, mockIptables, nil, policyRules, false, true)
	if err != nil {
		t.Fatalf("syncFilterRules: %v", err)
	}
	mockIptables.AssertExpectations(t)
}

// expectNoReplyMarkChains expects the check for leftover symmetric routing
// chains, and reports that there are none.
func expectNoReplyMarkChains(m *mocks.IpTables) {
	for _, chain := range []string{"WIGGLENET-REPLY-PRE", "WIGGLENET-REPLY-OUT"} {
		m.On("ChainExists", iptables.TableMangle, iptables.Chain(chain)).
			Return(false, errors.New("chain does not exist")).Once()
	}
}

func TestSyncRulesSymmetricRouting(t *testing.T) {
	_, ctx := ktesting.NewTestContext(t)

	origFilterIPv4, origFilterIPv6 := config.FilterIPv4, config.FilterIPv6
	origMasqIPv4, origMasqIPv6 := config.MasqueradeIPv4, config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origSymmetric, origFirewallOnly := config.SymmetricRouting, config.FirewallOnly
	origNativeV4 := config.NativeRoutingIPv4
	origMark := config.ReplyMark
	defer func() {
		config.FilterIPv4, config.FilterIPv6 = origFilterIPv4, origFilterIPv6
		config.MasqueradeIPv4, config.MasqueradeIPv6 = origMasqIPv4, origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.SymmetricRouting, config.FirewallOnly = origSymmetric, origFirewallOnly
		config.NativeRoutingIPv4 = origNativeV4
		config.ReplyMark = origMark
	}()

	config.FilterIPv4, config.FilterIPv6 = false, false
	config.MasqueradeIPv4, config.MasqueradeIPv6 = false, false
	config.EnableNetworkPolicy = false
	config.SymmetricRouting, config.FirewallOnly = true, false
	config.NativeRoutingIPv4 = false
	config.ReplyMark = 0x1000000

	ipv4Only := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("10.0.1.0/24")}
	dualStack := append([]netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}, ipv4Only...)

	// sources lists the -s matches expected in WIGGLENET-REPLY-PRE
	expectReplyMark := func(m *mocks.IpTables, sources ...string) {
		m.On("EnsureChain", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-PRE")).Return(true, nil)
		m.On("EnsureChain", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-OUT")).Return(true, nil)
		m.On("EnsureRule", iptables.Append, iptables.TableMangle, iptables.ChainPrerouting,
			"-m", "comment", "--comment", "wigglenet symmetric routing", "-j", "WIGGLENET-REPLY-PRE",
		).Return(true, nil)
		m.On("EnsureRule", iptables.Append, iptables.TableMangle, iptables.ChainOutput,
			"-m", "comment", "--comment", "wigglenet symmetric routing", "-j", "WIGGLENET-REPLY-OUT",
		).Return(true, nil)
		rules := "*mangle\n" +
			"-F WIGGLENET-REPLY-PRE\n" +
			":WIGGLENET-REPLY-PRE - [0:0]\n" +
			"-F WIGGLENET-REPLY-OUT\n" +
			":WIGGLENET-REPLY-OUT - [0:0]\n"
		for _, source := range sources {
			rules += "-A WIGGLENET-REPLY-PRE ! -i " + config.WGLinkName + " -s " + source +
				" -m conntrack --ctstate NEW -m rpfilter --invert -j CONNMARK --or-mark 0x1000000\n"
		}
		rules += "-A WIGGLENET-REPLY-PRE -m conntrack --ctdir REPLY -m connmark --mark 0x1000000/0x1000000 -j MARK --or-mark 0x1000000\n" +
			"-A WIGGLENET-REPLY-OUT -m conntrack --ctdir REPLY -m connmark --mark 0x1000000/0x1000000 -j MARK --or-mark 0x1000000\n" +
			"COMMIT\n"
		m.On("RestoreAll", []byte(rules), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)
	}
	expectRemoval := func(m *mocks.IpTables) {
		m.On("ChainExists", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-PRE")).Return(true, nil).Once()
		m.On("ChainExists", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-OUT")).Return(true, nil).Once()
		m.On("DeleteRule", iptables.TableMangle, iptables.ChainPrerouting,
			"-m", "comment", "--comment", "wigglenet symmetric routing", "-j", "WIGGLENET-REPLY-PRE",
		).Return(nil)
		m.On("DeleteRule", iptables.TableMangle, iptables.ChainOutput,
			"-m", "comment", "--comment", "wigglenet symmetric routing", "-j", "WIGGLENET-REPLY-OUT",
		).Return(nil)
		m.On("RestoreAll", []byte(`*mangle
:WIGGLENET-REPLY-PRE - [0:0]
:WIGGLENET-REPLY-OUT - [0:0]
-X WIGGLENET-REPLY-PRE
-X WIGGLENET-REPLY-OUT
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)
	}
	expectPartialRemoval := func(m *mocks.IpTables) {
		m.On("ChainExists", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-PRE")).Return(false, errors.New("chain does not exist")).Once()
		m.On("ChainExists", iptables.TableMangle, iptables.Chain("WIGGLENET-REPLY-OUT")).Return(true, nil).Once()
		m.On("DeleteRule", iptables.TableMangle, iptables.ChainOutput,
			"-m", "comment", "--comment", "wigglenet symmetric routing", "-j", "WIGGLENET-REPLY-OUT",
		).Return(nil)
		m.On("RestoreAll", []byte(`*mangle
:WIGGLENET-REPLY-PRE - [0:0]
:WIGGLENET-REPLY-OUT - [0:0]
-X WIGGLENET-REPLY-PRE
-X WIGGLENET-REPLY-OUT
COMMIT
`), iptables.NoFlushTables, iptables.NoRestoreCounters).Return(nil)
	}
	// Pod CIDRs are summarized: the two IPv4 ones into a /23
	expectReplyMark4 := func(m *mocks.IpTables) { expectReplyMark(m, "10.0.0.0/23") }
	expectReplyMark6 := func(m *mocks.IpTables) { expectReplyMark(m, "2001:db8::/64") }

	for _, tc := range []struct {
		name                    string
		symmetric, firewallOnly bool
		nativeV4                bool
		podCIDRs                []netip.Prefix
		expect4, expect6        func(*mocks.IpTables)
	}{
		{"dual-stack", true, false, false, dualStack, expectReplyMark4, expectReplyMark6},
		// IPv6 is not touched at all: ip6tables may be unusable on the node
		{"IPv4-only cluster", true, false, false, ipv4Only, expectReplyMark4, nil},
		{"IPv4 natively routed", true, false, true, dualStack, expectRemoval, expectReplyMark6},
		// Switching it off (or not using the tunnel) removes leftover chains
		{"disabled, chains left behind", false, false, false, dualStack, expectRemoval, expectRemoval},
		{"firewall only, chains left behind", true, true, false, dualStack, expectRemoval, expectRemoval},
		{"disabled, nothing to remove", false, false, false, dualStack, expectNoReplyMarkChains, expectNoReplyMarkChains},
		// Only the jump to the chain that exists is removed: checking for a
		// jump to a missing chain fails
		{"disabled, one chain left behind", false, false, false, dualStack, expectPartialRemoval, expectNoReplyMarkChains},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.SymmetricRouting, config.FirewallOnly = tc.symmetric, tc.firewallOnly
			config.NativeRoutingIPv4 = tc.nativeV4
			// No expectations: any call fails the test
			ip4, ip6 := new(mocks.IpTables), new(mocks.IpTables)
			if tc.expect4 != nil {
				tc.expect4(ip4)
			}
			if tc.expect6 != nil {
				tc.expect6(ip6)
			}
			manager := &iptablesManager{ip4tables: ip4, ip6tables: ip6, currentPodCIDRs: tc.podCIDRs}
			if err := manager.syncRules(ctx); err != nil {
				t.Fatalf("syncRules: %v", err)
			}
			ip4.AssertExpectations(t)
			ip6.AssertExpectations(t)
		})
	}
}
