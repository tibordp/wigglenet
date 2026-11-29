package util

import (
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
)

// withTestNetns runs fn in a fresh network namespace. It needs root (or
// CAP_NET_ADMIN + CAP_SYS_ADMIN) and is skipped otherwise.
func withTestNetns(t *testing.T, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	orig, err := netns.Get()
	require.NoError(t, err)
	defer orig.Close()

	ns, err := netns.New()
	if err != nil {
		t.Skipf("cannot create a network namespace (needs CAP_SYS_ADMIN): %v", err)
	}
	defer ns.Close()
	defer func() { require.NoError(t, netns.Set(orig)) }()

	fn()
}

func addDummy(t *testing.T, name string, mtu int, cidrs ...string) netlink.Link {
	t.Helper()
	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, MTU: mtu}}
	require.NoError(t, netlink.LinkAdd(link))
	require.NoError(t, netlink.LinkSetUp(link))
	for _, cidr := range cidrs {
		addr, err := netlink.ParseAddr(cidr)
		require.NoError(t, err)
		require.NoError(t, netlink.AddrAdd(link, addr))
	}
	return link
}

func TestLinkMTU(t *testing.T) {
	withTestNetns(t, func() {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		require.NoError(t, netlink.LinkSetUp(lo))

		private := addDummy(t, "private0", 1450, "10.1.0.2/24")
		public := addDummy(t, "public0", 1500, "10.2.0.2/24")

		// Default route via the public interface; a narrower route with its
		// own MTU via the private one.
		require.NoError(t, netlink.RouteAdd(&netlink.Route{
			LinkIndex: public.Attrs().Index,
			Gw:        net.ParseIP("10.2.0.1"),
		}))
		_, narrow, _ := net.ParseCIDR("198.51.100.0/24")
		require.NoError(t, netlink.RouteAdd(&netlink.Route{
			LinkIndex: private.Attrs().Index,
			Dst:       narrow,
			MTU:       1300,
		}))

		addrs := func(s ...string) []netip.Addr {
			result := make([]netip.Addr, 0, len(s))
			for _, a := range s {
				result = append(result, netip.MustParseAddr(a))
			}
			return result
		}

		// Assigned address: the MTU of the interface it's on.
		mtu, err := LinkMTU(addrs("10.1.0.2"))
		require.NoError(t, err)
		assert.Equal(t, 1450, mtu)

		// Address not assigned locally (e.g. a NATed ExternalIP): the
		// interface of the route towards it.
		mtu, err = LinkMTU(addrs("203.0.113.5"))
		require.NoError(t, err)
		assert.Equal(t, 1500, mtu)

		// A route's own MTU caps the interface MTU.
		mtu, err = LinkMTU(addrs("198.51.100.7"))
		require.NoError(t, err)
		assert.Equal(t, 1300, mtu)

		// The smallest of all wins.
		mtu, err = LinkMTU(addrs("10.2.0.2", "10.1.0.2", "203.0.113.5"))
		require.NoError(t, err)
		assert.Equal(t, 1450, mtu)

		// Loopback is ignored; nothing left is an error.
		_, err = LinkMTU(addrs("127.0.0.1"))
		assert.Error(t, err)
	})
}
