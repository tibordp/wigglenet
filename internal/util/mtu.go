package util

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/tibordp/wigglenet/internal/config"
	"github.com/vishvananda/netlink"
)

// LinkMTU returns the smallest MTU among the interfaces that carry the given
// host addresses: the interface each address is assigned to or, for an
// address that is not assigned locally (e.g. a NATed ExternalIP), the
// interface of the route towards it (capped by the route's own MTU, if set).
// Loopback and the WireGuard interface itself are ignored.
func LinkMTU(addrs []netip.Addr) (int, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return 0, err
	}
	byIndex := make(map[int]netlink.Link, len(links))
	for _, link := range links {
		byIndex[link.Attrs().Index] = link
	}

	localAddrs, err := netlink.AddrList(nil, netlink.FAMILY_ALL)
	if err != nil {
		return 0, err
	}
	owner := make(map[netip.Addr]int, len(localAddrs))
	for _, a := range localAddrs {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			owner[ip.Unmap()] = a.LinkIndex
		}
	}

	usable := func(link netlink.Link) bool {
		return link != nil &&
			link.Attrs().Flags&net.FlagLoopback == 0 &&
			link.Attrs().Name != config.WGLinkName
	}

	mtu := 0
	for _, addr := range addrs {
		var m int
		if idx, ok := owner[addr]; ok {
			link := byIndex[idx]
			if !usable(link) {
				continue
			}
			m = link.Attrs().MTU
		} else {
			routes, err := netlink.RouteGet(addr.AsSlice())
			if err != nil || len(routes) == 0 {
				continue
			}
			link := byIndex[routes[0].LinkIndex]
			if !usable(link) {
				continue
			}
			m = link.Attrs().MTU
			if r := routes[0].MTU; r > 0 && r < m {
				m = r
			}
		}
		if m > 0 && (mtu == 0 || m < mtu) {
			mtu = m
		}
	}

	if mtu == 0 {
		return 0, fmt.Errorf("could not find an interface carrying any of %v", addrs)
	}
	return mtu, nil
}
