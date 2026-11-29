package controller

import (
	"context"
	"net/netip"

	"github.com/tibordp/wigglenet/internal/config"
	"github.com/tibordp/wigglenet/internal/util"
	v1 "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
)

const (
	// WireGuard encapsulation overhead: outer IP header + UDP (8) + WireGuard (32).
	wireguardOverheadIPv4 = 20 + 8 + 32
	wireguardOverheadIPv6 = 40 + 8 + 32

	// Minimum link MTU for IPv6 (RFC 8200).
	minIPv6MTU = 1280
)

// podMTU returns the MTU for the WireGuard link and pod interfaces on the
// local node, or 0 if it can't be determined (leaving the MTUs at their
// defaults).
//
// Unless overridden by MTU, it is the smallest MTU among the interfaces
// carrying the node's addresses, minus the WireGuard overhead. Only addresses
// of families the tunnel may use (WG_IP_FAMILY) are considered. The overhead is
// that of an IPv6 tunnel unless the tunnel can only run over IPv4, since in
// dual-stack mode each peer's endpoint family depends on that peer's addresses.
// With native routing for both families there is no tunnel, so pods get the
// underlay MTU as is.
func (c *controller) podMTU(ctx context.Context, node *v1.Node) int {
	logger := klog.FromContext(ctx)

	mtu := config.MTU
	if mtu == 0 {
		nodeAddresses, err := getNodeAddresses(ctx, node)
		if err != nil || len(nodeAddresses) == 0 {
			return 0
		}

		addrs := nodeAddresses
		overhead := 0
		if !config.NativeRouting {
			addrs = tunnelAddresses(nodeAddresses, config.WireguardIPFamily)
			overhead = wireguardOverheadIPv4
			for _, addr := range addrs {
				if addr.Is6() {
					overhead = wireguardOverheadIPv6
					break
				}
			}
		}

		underlay, err := c.linkMTU(addrs)
		if err != nil {
			if c.lastMTU != -1 {
				logger.Info("could not detect MTU, leaving it unset; set MTU to configure it explicitly", "error", err)
				c.lastMTU = -1
			}
			return 0
		}
		mtu = underlay - overhead
	}

	if mtu != c.lastMTU {
		logger.Info("using MTU for pod interfaces", "mtu", mtu)
		if mtu < minIPv6MTU && hasIPv6(util.GetPodCIDRsFromAnnotation(node)) {
			logger.Info("WARNING: MTU is below the IPv6 minimum, IPv6 will not work on pod interfaces", "mtu", mtu, "minimum", minIPv6MTU)
		}
		c.lastMTU = mtu
	}
	return mtu
}

// tunnelAddresses returns the addresses of the families the WireGuard tunnel
// may use as its endpoint.
func tunnelAddresses(addrs []netip.Addr, family config.IPFamily) []netip.Addr {
	result := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if family == config.DualStackFamily ||
			(family == config.IPv4Family && addr.Is4()) ||
			(family == config.IPv6Family && addr.Is6()) {
			result = append(result, addr)
		}
	}
	return result
}

func hasIPv6(prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Addr().Is6() {
			return true
		}
	}
	return false
}
