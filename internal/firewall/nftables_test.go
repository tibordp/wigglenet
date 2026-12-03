package firewall

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tibordp/wigglenet/internal/config"
	"sigs.k8s.io/knftables"
)

func newTestNftablesManager(nft knftables.Interface) *nftablesManager {
	return &nftablesManager{
		nft:             nft,
		podCIDRUpdates:  make(chan []netip.Prefix),
		policyUpdates:   make(chan []NetworkPolicyRule),
		currentPodCIDRs: []netip.Prefix{},
		currentPolicies: []NetworkPolicyRule{},
	}
}

func TestNftablesSyncFilterRules(t *testing.T) {
	// Save and restore config
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = true
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/64"),
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// Verify table was created
	require.NotNil(t, fake.Table)

	// Verify forward chain exists and is a base chain
	fwdChain := fake.Table.Chains[nftForwardChain]
	require.NotNil(t, fwdChain)
	assert.Equal(t, knftables.ForwardHook, *fwdChain.Hook)
	assert.Equal(t, knftables.FilterType, *fwdChain.Type)

	// Verify firewall chain exists
	firewallChain := fake.Table.Chains[nftFirewallChain]
	require.NotNil(t, firewallChain)

	// Verify rules in firewall chain
	rules := firewallChain.Rules
	require.GreaterOrEqual(t, len(rules), 4)

	assert.Equal(t, "ct state established,related accept", rules[0].Rule)
	assert.Equal(t, "meta nfproto ipv6 meta l4proto icmpv6 accept", rules[1].Rule)
	assert.Contains(t, rules[2].Rule, "ip6 saddr @pod-cidrs-v6 accept")
	assert.Equal(t, "meta nfproto ipv6 drop", rules[3].Rule)

	// Verify pod CIDR set was populated
	v6Set := fake.Table.Sets[nftPodCIDRsV6]
	require.NotNil(t, v6Set)
	assert.Len(t, v6Set.Elements, 1)
	assert.Equal(t, []string{"2001:db8::/64"}, v6Set.Elements[0].Key)
}

// TestNftablesSyncMasqueradeRules checks the rendered masquerade chain for
// every combination of per-family masquerading.
func TestNftablesSyncMasqueradeRules(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	tests := []struct {
		name     string
		masqIPv4 bool
		masqIPv6 bool
		want     []string // nil means no masquerade chain at all
	}{
		{
			name:     "both families",
			masqIPv4: true,
			masqIPv6: true,
			want: []string{
				"fib daddr type local accept",
				"ip daddr @pod-cidrs-v4 accept",
				"ip6 daddr @pod-cidrs-v6 accept",
				"masquerade",
			},
		},
		{
			name:     "IPv4 only",
			masqIPv4: true,
			masqIPv6: false,
			want: []string{
				"fib daddr type local accept",
				"ip daddr @pod-cidrs-v4 accept",
				"meta nfproto ipv4 masquerade",
			},
		},
		{
			name:     "IPv6 only",
			masqIPv4: false,
			masqIPv6: true,
			want: []string{
				"fib daddr type local accept",
				"ip6 daddr @pod-cidrs-v6 accept",
				"meta nfproto ipv6 masquerade",
			},
		},
		{
			name:     "neither family",
			masqIPv4: false,
			masqIPv6: false,
			want:     nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			config.FilterIPv4 = false
			config.FilterIPv6 = false
			config.MasqueradeIPv4 = tt.masqIPv4
			config.MasqueradeIPv6 = tt.masqIPv6
			config.EnableNetworkPolicy = false

			fake := knftables.NewFake(knftables.InetFamily, nftTable)
			manager := newTestNftablesManager(fake)
			manager.currentPodCIDRs = []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("2001:db8::/64"),
			}

			require.NoError(t, manager.syncRules(context.Background()))

			if tt.want == nil {
				assert.Nil(t, fake.Table.Chains[nftMasqueradeChain])
				assert.Nil(t, fake.Table.Chains[nftPostroutingChain])
				return
			}

			postChain := fake.Table.Chains[nftPostroutingChain]
			require.NotNil(t, postChain)
			assert.Equal(t, knftables.PostroutingHook, *postChain.Hook)
			assert.Equal(t, knftables.NATType, *postChain.Type)
			require.Len(t, postChain.Rules, 1)
			assert.Equal(t, "jump "+nftMasqueradeChain, postChain.Rules[0].Rule)

			masqChain := fake.Table.Chains[nftMasqueradeChain]
			require.NotNil(t, masqChain)
			var got []string
			for _, r := range masqChain.Rules {
				got = append(got, r.Rule)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// masqueradesFamily reports whether an nftables rule from the (inet-family)
// masquerade chain can masquerade packets of the given family ("ipv4" or
// "ipv6"). A masquerade rule without an explicit family match applies to both.
func masqueradesFamily(rule, family string) bool {
	if !strings.Contains(rule, "masquerade") {
		return false
	}
	other := "ipv6"
	if family == "ipv6" {
		other = "ipv4"
	}
	return !strings.Contains(rule, "meta nfproto "+other)
}

// TestNftablesMasqueradeSingleFamily is a regression test: the masquerade
// chain lives in an `inet` table and sees both families, so with only one
// family's masquerading enabled, no rule may masquerade the other family.
// Previously the chain ended in a bare `masquerade`, which with
// MASQUERADE_IPV4=true/MASQUERADE_IPV6=false SNATed every forwarded IPv6
// packet (including pod-to-pod), breaking IPv6 ingress NetworkPolicies and
// hiding real client addresses from pods.
func TestNftablesMasqueradeSingleFamily(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	tests := []struct {
		name      string
		masqIPv4  bool
		masqIPv6  bool
		enabled   string
		forbidden string
	}{
		{name: "IPv4 only", masqIPv4: true, masqIPv6: false, enabled: "ipv4", forbidden: "ipv6"},
		{name: "IPv6 only", masqIPv4: false, masqIPv6: true, enabled: "ipv6", forbidden: "ipv4"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Mirror the reported setup: dual-stack with NetworkPolicy on.
			config.FilterIPv4 = false
			config.FilterIPv6 = false
			config.MasqueradeIPv4 = tt.masqIPv4
			config.MasqueradeIPv6 = tt.masqIPv6
			config.EnableNetworkPolicy = true

			fake := knftables.NewFake(knftables.InetFamily, nftTable)
			manager := newTestNftablesManager(fake)
			manager.currentPodCIDRs = []netip.Prefix{
				netip.MustParsePrefix("10.0.0.0/24"),
				netip.MustParsePrefix("2a01:4f8:1c18:4a76:1::/80"),
			}

			require.NoError(t, manager.syncRules(context.Background()))

			// Check every chain in the table, not just the masquerade chain,
			// so a masquerade rule added elsewhere is caught too.
			masqueradesEnabled := false
			for name, chain := range fake.Table.Chains {
				for _, r := range chain.Rules {
					assert.Falsef(t, masqueradesFamily(r.Rule, tt.forbidden),
						"chain %q rule %q masquerades %s, but only %s masquerading is enabled",
						name, r.Rule, tt.forbidden, tt.enabled)
					if masqueradesFamily(r.Rule, tt.enabled) {
						masqueradesEnabled = true
					}
				}
			}
			assert.Truef(t, masqueradesEnabled, "expected a rule masquerading %s", tt.enabled)
		})
	}
}

func TestNftablesSyncNetworkPolicy(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("2001:db8::/64"),
	}
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("2001:db8::2")},
			Action:     "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("2001:db8::1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// Verify netpol chain exists and has jumps to sub-chains
	mainChain := fake.Table.Chains[nftNetpolChain]
	require.NotNil(t, mainChain)

	assert.Equal(t, "ct state established,related accept", mainChain.Rules[0].Rule)
	assert.Equal(t, "meta nfproto ipv6 meta l4proto icmpv6 accept", mainChain.Rules[1].Rule)
	assert.Equal(t, "jump netpol-egress", mainChain.Rules[2].Rule)
	assert.Equal(t, "jump netpol-ingress", mainChain.Rules[3].Rule)

	// Allow rule should be in the ingress sub-chain with "return" verdict
	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	foundAllow := false
	for _, r := range ingressChain.Rules {
		if containsAll(r.Rule, "ip6 daddr 2001:db8::1", "ip6 saddr 2001:db8::2", "return") {
			foundAllow = true
			break
		}
	}
	assert.True(t, foundAllow, "expected ingress allow rule with return verdict")

	// Verify deny set was populated and deny rule is in ingress sub-chain
	ingressV6Set := fake.Table.Sets[nftNetpolIngressV6]
	require.NotNil(t, ingressV6Set)
	assert.Len(t, ingressV6Set.Elements, 1)

	foundDeny := false
	for _, r := range ingressChain.Rules {
		if r.Rule == "ip6 daddr @netpol-ingress-v6 drop" {
			foundDeny = true
			break
		}
	}
	assert.True(t, foundDeny, "expected default deny rule in ingress sub-chain")
}

func TestNftablesNetworkPolicyWithPorts(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			PortRules:  []PortRule{{Protocol: "TCP", Port: 80}},
			Action:     "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	// Find the allow rule with port match in ingress sub-chain
	foundAllow := false
	for _, r := range ingressChain.Rules {
		if r.Rule != "" &&
			containsAll(r.Rule, "ip daddr 10.0.0.1", "ip saddr 10.0.0.2", "meta l4proto tcp", "th dport 80", "return") {
			foundAllow = true
			break
		}
	}
	assert.True(t, foundAllow, "expected allow rule with port match and return verdict")
}

func TestNftablesDualStack(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = true
	config.FilterIPv6 = true
	config.MasqueradeIPv4 = true
	config.MasqueradeIPv6 = true
	config.EnableNetworkPolicy = false

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("2001:db8::/64"),
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// Both pod CIDR sets should be populated
	v4Set := fake.Table.Sets[nftPodCIDRsV4]
	require.NotNil(t, v4Set)
	assert.Len(t, v4Set.Elements, 1)
	assert.Equal(t, []string{"10.0.0.0/24"}, v4Set.Elements[0].Key)

	v6Set := fake.Table.Sets[nftPodCIDRsV6]
	require.NotNil(t, v6Set)
	assert.Len(t, v6Set.Elements, 1)

	// Firewall chain should have rules for both families
	firewallChain := fake.Table.Chains[nftFirewallChain]
	require.NotNil(t, firewallChain)

	foundV4 := false
	foundV6 := false
	for _, r := range firewallChain.Rules {
		if r.Rule == "ip saddr @pod-cidrs-v4 accept" {
			foundV4 = true
		}
		if r.Rule == "ip6 saddr @pod-cidrs-v6 accept" {
			foundV6 = true
		}
	}
	assert.True(t, foundV4, "expected IPv4 pod CIDR rule")
	assert.True(t, foundV6, "expected IPv6 pod CIDR rule")

	// Masquerade chain should have rules for both families
	masqChain := fake.Table.Chains[nftMasqueradeChain]
	require.NotNil(t, masqChain)

	foundV4Masq := false
	foundV6Masq := false
	for _, r := range masqChain.Rules {
		if r.Rule == "ip daddr @pod-cidrs-v4 accept" {
			foundV4Masq = true
		}
		if r.Rule == "ip6 daddr @pod-cidrs-v6 accept" {
			foundV6Masq = true
		}
	}
	assert.True(t, foundV4Masq, "expected IPv4 masquerade skip rule")
	assert.True(t, foundV6Masq, "expected IPv6 masquerade skip rule")
}

// TestNftablesNetpolBeforeFirewall is a regression test for a NetworkPolicy
// bypass: when global filtering and NetworkPolicy are both enabled, the forward
// chain must jump to the netpol chain *before* the firewall chain. The firewall
// chain whitelists pod-sourced traffic with a terminal `accept`, so if it ran
// first it would short-circuit ruleset evaluation and skip NetworkPolicy for all
// pod-to-pod traffic.
func TestNftablesNetpolBeforeFirewall(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = true
	config.FilterIPv6 = true
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
	}
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.5")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	fwdChain := fake.Table.Chains[nftForwardChain]
	require.NotNil(t, fwdChain)

	netpolIdx, firewallIdx := -1, -1
	for i, r := range fwdChain.Rules {
		switch r.Rule {
		case "jump " + nftNetpolChain:
			netpolIdx = i
		case "jump " + nftFirewallChain:
			firewallIdx = i
		}
	}

	require.NotEqual(t, -1, netpolIdx, "forward chain must jump to netpol chain")
	require.NotEqual(t, -1, firewallIdx, "forward chain must jump to firewall chain")
	assert.Less(t, netpolIdx, firewallIdx,
		"netpol jump must come before firewall jump, otherwise the firewall chain's "+
			"terminal accept of pod-sourced traffic bypasses NetworkPolicy")
}

func TestNftablesNetworkPolicyMultiplePeers(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedIPs: []netip.Addr{
				netip.MustParseAddr("10.0.0.2"),
				netip.MustParseAddr("10.0.0.3"),
				netip.MustParseAddr("10.0.0.4"),
			},
			Action: "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	// Should use anonymous set syntax for multiple peers in ingress sub-chain
	foundAnonSet := false
	for _, r := range ingressChain.Rules {
		if r.Rule != "" &&
			containsAll(r.Rule, "ip daddr 10.0.0.1", "ip saddr {", "10.0.0.2", "10.0.0.3", "10.0.0.4", "return") {
			foundAnonSet = true
			break
		}
	}
	assert.True(t, foundAnonSet, "expected allow rule with anonymous set for multiple peers")
}

func TestNftablesEgressPolicy(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:    "egress",
			PodIPs:       []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedCIDRs: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
			Action:       "allow",
		},
		{
			Direction: "egress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	egressChain := fake.Table.Chains[nftNetpolEgressChain]
	require.NotNil(t, egressChain)

	// Verify egress allow rule in egress sub-chain with return verdict
	foundEgressAllow := false
	for _, r := range egressChain.Rules {
		if containsAll(r.Rule, "ip saddr 10.0.0.1", "ip daddr 192.168.0.0/16", "return") {
			foundEgressAllow = true
			break
		}
	}
	assert.True(t, foundEgressAllow, "expected egress allow rule with return verdict")

	// Verify egress deny set and deny rule in egress sub-chain
	egressV4Set := fake.Table.Sets[nftNetpolEgressV4]
	require.NotNil(t, egressV4Set)
	assert.Len(t, egressV4Set.Elements, 1)

	foundDeny := false
	for _, r := range egressChain.Rules {
		if r.Rule == "ip saddr @netpol-egress-v4 drop" {
			foundDeny = true
			break
		}
	}
	assert.True(t, foundDeny, "expected default deny egress rule in egress sub-chain")
}

func TestNftablesMixedProtocolPorts(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			PortRules: []PortRule{
				{Protocol: "TCP", Port: 80},
				{Protocol: "UDP", Port: 53},
			},
			Action: "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	// Should have separate rules for TCP and UDP (not one combined rule)
	foundTCP := false
	foundUDP := false
	for _, r := range ingressChain.Rules {
		if containsAll(r.Rule, "meta l4proto tcp", "th dport 80", "return") {
			foundTCP = true
		}
		if containsAll(r.Rule, "meta l4proto udp", "th dport 53", "return") {
			foundUDP = true
		}
	}
	assert.True(t, foundTCP, "expected TCP port 80 rule")
	assert.True(t, foundUDP, "expected UDP port 53 rule")
}

func TestNftablesEndPort(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			PortRules:  []PortRule{{Protocol: "TCP", Port: 8000, EndPort: 9000}},
			Action:     "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	foundRange := false
	for _, r := range ingressChain.Rules {
		if containsAll(r.Rule, "meta l4proto tcp", "th dport 8000-9000", "return") {
			foundRange = true
			break
		}
	}
	assert.True(t, foundRange, "expected port range 8000-9000 rule with return verdict")
}

func TestNftablesSCTPPort(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = true

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPolicies = []NetworkPolicyRule{
		{
			Direction:  "ingress",
			PodIPs:     []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			AllowedIPs: []netip.Addr{netip.MustParseAddr("10.0.0.2")},
			PortRules:  []PortRule{{Protocol: "SCTP", Port: 80}},
			Action:     "allow",
		},
		{
			Direction: "ingress",
			PodIPs:    []netip.Addr{netip.MustParseAddr("10.0.0.1")},
			Action:    "deny",
		},
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	ingressChain := fake.Table.Chains[nftNetpolIngressChain]
	require.NotNil(t, ingressChain)

	foundSCTP := false
	for _, r := range ingressChain.Rules {
		if containsAll(r.Rule, "meta l4proto sctp", "th dport 80", "return") {
			foundSCTP = true
			break
		}
	}
	assert.True(t, foundSCTP, "expected SCTP port 80 rule with return verdict")
}

func TestNftablesFlowtableEnabled(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origFlowtable := config.EnableFlowtable
	origDevices := config.FlowtableDevices
	origThreshold := config.FlowtablePacketThreshold
	origBackend := config.FirewallBackendMode
	origSymmetric, origMark := config.SymmetricRouting, config.ReplyMark
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.EnableFlowtable = origFlowtable
		config.FlowtableDevices = origDevices
		config.FlowtablePacketThreshold = origThreshold
		config.FirewallBackendMode = origBackend
		config.SymmetricRouting, config.ReplyMark = origSymmetric, origMark
	}()

	config.FilterIPv4 = true
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false
	config.EnableFlowtable = true
	config.FlowtableDevices = "eth0,wigglenet"
	config.FlowtablePacketThreshold = 64
	config.FirewallBackendMode = config.BackendNftables
	config.SymmetricRouting = false

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// Verify flowtable was created
	ft := fake.Table.Flowtables[nftFlowtable]
	require.NotNil(t, ft, "expected flowtable to be created")
	assert.Equal(t, []string{"eth0", "wigglenet"}, ft.Devices)
	assert.Equal(t, knftables.FilterIngressPriority, *ft.Priority)

	// Verify forward chain exists and has offload rule as first rule
	fwdChain := fake.Table.Chains[nftForwardChain]
	require.NotNil(t, fwdChain)
	require.GreaterOrEqual(t, len(fwdChain.Rules), 2)

	assert.Equal(t, "ct state established ct packets > 64 flow offload @fastpath", fwdChain.Rules[0].Rule)
	assert.Equal(t, "jump firewall", fwdChain.Rules[1].Rule)

	// With symmetric routing, connections marked for it are not offloaded:
	// offloaded replies would skip the chain that marks them
	config.SymmetricRouting, config.ReplyMark = true, 0x1000000
	require.NoError(t, manager.syncRules(context.Background()))
	fwdChain = fake.Table.Chains[nftForwardChain]
	assert.Equal(t, "ct state established ct packets > 64 ct mark and 0x1000000 != 0x1000000 flow offload @fastpath", fwdChain.Rules[0].Rule)
}

func TestNftablesFlowtableDisabled(t *testing.T) {
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origFlowtable := config.EnableFlowtable
	origBackend := config.FirewallBackendMode
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.EnableFlowtable = origFlowtable
		config.FirewallBackendMode = origBackend
	}()

	config.FilterIPv4 = true
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false
	config.EnableFlowtable = false
	config.FirewallBackendMode = config.BackendNftables

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	manager.currentPodCIDRs = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
	}

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// No flowtable should exist
	assert.Empty(t, fake.Table.Flowtables)

	// Forward chain should exist (filter is enabled) but no offload rule
	fwdChain := fake.Table.Chains[nftForwardChain]
	require.NotNil(t, fwdChain)
	for _, r := range fwdChain.Rules {
		assert.NotContains(t, r.Rule, "flow offload")
	}
}

func TestNftablesFlowtableOnlyMode(t *testing.T) {
	// Flowtable should create a forward chain even without filter or netpol
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origFlowtable := config.EnableFlowtable
	origDevices := config.FlowtableDevices
	origThreshold := config.FlowtablePacketThreshold
	origBackend := config.FirewallBackendMode
	origSymmetric := config.SymmetricRouting
	defer func() {
		config.SymmetricRouting = origSymmetric
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.EnableFlowtable = origFlowtable
		config.FlowtableDevices = origDevices
		config.FlowtablePacketThreshold = origThreshold
		config.FirewallBackendMode = origBackend
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false
	config.EnableFlowtable = true
	config.FlowtableDevices = "eth0"
	config.FlowtablePacketThreshold = 20
	config.FirewallBackendMode = config.BackendNftables
	// Covered by TestNftablesFlowtableEnabled
	config.SymmetricRouting = false

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// Forward chain should be created for flowtable offload
	fwdChain := fake.Table.Chains[nftForwardChain]
	require.NotNil(t, fwdChain)
	require.Len(t, fwdChain.Rules, 1)
	assert.Equal(t, "ct state established ct packets > 20 flow offload @fastpath", fwdChain.Rules[0].Rule)

	// No firewall or netpol chains
	assert.Nil(t, fake.Table.Chains[nftFirewallChain])
	assert.Nil(t, fake.Table.Chains[nftNetpolChain])
}

func TestNftablesFlowtableEmptyDevices(t *testing.T) {
	// Empty devices should disable flowtable gracefully
	origFilterIPv4 := config.FilterIPv4
	origFilterIPv6 := config.FilterIPv6
	origMasqIPv4 := config.MasqueradeIPv4
	origMasqIPv6 := config.MasqueradeIPv6
	origNetpol := config.EnableNetworkPolicy
	origFlowtable := config.EnableFlowtable
	origDevices := config.FlowtableDevices
	origBackend := config.FirewallBackendMode
	defer func() {
		config.FilterIPv4 = origFilterIPv4
		config.FilterIPv6 = origFilterIPv6
		config.MasqueradeIPv4 = origMasqIPv4
		config.MasqueradeIPv6 = origMasqIPv6
		config.EnableNetworkPolicy = origNetpol
		config.EnableFlowtable = origFlowtable
		config.FlowtableDevices = origDevices
		config.FirewallBackendMode = origBackend
	}()

	config.FilterIPv4 = false
	config.FilterIPv6 = false
	config.MasqueradeIPv4 = false
	config.MasqueradeIPv6 = false
	config.EnableNetworkPolicy = false
	config.EnableFlowtable = true
	config.FlowtableDevices = ""
	config.FirewallBackendMode = config.BackendNftables

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)

	err := manager.syncRules(context.Background())
	require.NoError(t, err)

	// No flowtable or forward chain should be created
	assert.Empty(t, fake.Table.Flowtables)
	assert.Nil(t, fake.Table.Chains[nftForwardChain])
}

func containsAll(s string, substrs ...string) bool {
	for _, sub := range substrs {
		if !contains(s, sub) {
			return false
		}
	}
	return true
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && searchString(s, substr)
}

func searchString(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestNftablesReplyMarkChains(t *testing.T) {
	origSymmetric, origFirewallOnly := config.SymmetricRouting, config.FirewallOnly
	origNativeV4, origNativeV6 := config.NativeRoutingIPv4, config.NativeRoutingIPv6
	origMark := config.ReplyMark
	defer func() {
		config.SymmetricRouting, config.FirewallOnly = origSymmetric, origFirewallOnly
		config.NativeRoutingIPv4, config.NativeRoutingIPv6 = origNativeV4, origNativeV6
		config.NativeRouting = origNativeV4 && origNativeV6
		config.ReplyMark = origMark
	}()
	setNative := func(v4, v6 bool) {
		config.NativeRoutingIPv4, config.NativeRoutingIPv6 = v4, v6
		config.NativeRouting = v4 && v6
	}

	config.SymmetricRouting, config.FirewallOnly = true, false
	setNative(false, false)
	config.ReplyMark = 0x1000000

	fake := knftables.NewFake(knftables.InetFamily, nftTable)
	manager := newTestNftablesManager(fake)
	require.NoError(t, manager.syncRules(context.Background()))

	pre := fake.Table.Chains[nftReplyMarkPreChain]
	require.NotNil(t, pre)
	// Prerouting, so that forwarded replies (e.g. from a NodePort's backend
	// on another node) are marked before they are routed
	assert.Equal(t, knftables.FilterType, *pre.Type)
	assert.Equal(t, knftables.PreroutingHook, *pre.Hook)
	require.Len(t, pre.Rules, 2)
	// Only connections whose source is routed through the tunnel but that
	// arrived outside it
	wgLink := `"` + config.WGLinkName + `"`
	assert.Equal(t, "ct state new iifname != "+wgLink+" fib saddr oifname "+wgLink+
		" ct mark set ct mark or 0x1000000", pre.Rules[0].Rule)
	assert.Equal(t, "ct direction reply ct mark and 0x1000000 == 0x1000000 meta mark set meta mark or 0x1000000", pre.Rules[1].Rule)

	out := fake.Table.Chains[nftReplyMarkOutChain]
	require.NotNil(t, out)
	// Only a route chain makes the kernel re-route after the mark is set
	assert.Equal(t, knftables.RouteType, *out.Type)
	assert.Equal(t, knftables.OutputHook, *out.Hook)
	require.Len(t, out.Rules, 1)
	assert.Equal(t, "ct direction reply ct mark and 0x1000000 == 0x1000000 meta mark set meta mark or 0x1000000", out.Rules[0].Rule)

	// Resyncing is idempotent
	require.NoError(t, manager.syncRules(context.Background()))
	assert.Len(t, fake.Table.Chains[nftReplyMarkPreChain].Rules, 2)
	assert.Len(t, fake.Table.Chains[nftReplyMarkOutChain].Rules, 1)

	// One natively routed family still has the tunnel for the other
	setNative(true, false)
	require.NoError(t, manager.syncRules(context.Background()))
	assert.NotNil(t, fake.Table.Chains[nftReplyMarkPreChain])

	// Switching it off removes the chains; so does not using the tunnel at all
	for _, tc := range []struct {
		name                    string
		symmetric, firewallOnly bool
		nativeV4, nativeV6      bool
	}{
		{"disabled", false, false, false, false},
		{"firewall only", true, true, false, false},
		{"native routing for both families", true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config.SymmetricRouting, config.FirewallOnly = true, false
			setNative(false, false)
			require.NoError(t, manager.syncRules(context.Background()))
			require.NotNil(t, fake.Table.Chains[nftReplyMarkPreChain])

			config.SymmetricRouting, config.FirewallOnly = tc.symmetric, tc.firewallOnly
			setNative(tc.nativeV4, tc.nativeV6)
			require.NoError(t, manager.syncRules(context.Background()))
			assert.Nil(t, fake.Table.Chains[nftReplyMarkPreChain])
			assert.Nil(t, fake.Table.Chains[nftReplyMarkOutChain])
		})
	}
}
