package wireguard

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/klog/v2"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/tibordp/wigglenet/internal/config"
	"github.com/tibordp/wigglenet/internal/util"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

type wireguardLink struct {
	netlink.LinkAttrs
}

func (wg *wireguardLink) Attrs() *netlink.LinkAttrs {
	return &wg.LinkAttrs
}

func (wg *wireguardLink) Type() string {
	return "wireguard"
}

// PeerStats contains per-peer metrics read from the WireGuard device.
type PeerStats struct {
	PublicKey         string
	Endpoint          string
	LastHandshakeTime time.Time
	ReceiveBytes      int64
	TransmitBytes     int64
}

type Manager interface {
	ApplyConfiguration(ctx context.Context, config *WireguardConfig, logger klog.Logger) error
	PublicKey() []byte
	// PeerStats reads current peer statistics from the WireGuard device.
	PeerStats() ([]PeerStats, error)
}

type wireguardManager struct {
	link              netlink.Link
	wgctrl            wgctrl.Client
	privateKey        wgtypes.Key
	publicKey         wgtypes.Key
	lastAppliedConfig *WireguardConfig
	// presharedKey is used with every peer; the zero key means none
	presharedKey wgtypes.Key
}

type WireguardConfig struct {
	Addresses []netip.Addr
	Peers     []Peer
	// MTU of the WireGuard link; 0 leaves it unchanged (kernel default 1420).
	MTU int
}

func NewConfig(addresses []netip.Addr, peers []Peer, mtu int) WireguardConfig {
	config := WireguardConfig{
		Addresses: addresses,
		Peers:     peers,
		MTU:       mtu,
	}
	config.canonicalize()
	return config
}

func (c *WireguardConfig) canonicalize() {
	// Sort the peers so that the slice of peers will not change
	// under deep comparison.
	sort.Slice(c.Addresses, func(i, j int) bool {
		return c.Addresses[i].Compare(c.Addresses[j]) < 0
	})
	sort.Slice(c.Peers, func(i, j int) bool {
		return c.Peers[i].PublicKey.String() < c.Peers[j].PublicKey.String()
	})
}

type Peer struct {
	Endpoint  netip.Addr
	NodeCIDRs []netip.Prefix
	PodCIDRs  []netip.Prefix
	PublicKey wgtypes.Key
}

func (c *wireguardManager) PublicKey() []byte {
	return c.publicKey[:]
}

func (c *wireguardManager) PeerStats() ([]PeerStats, error) {
	device, err := c.wgctrl.Device(c.link.Attrs().Name)
	if err != nil {
		return nil, err
	}

	stats := make([]PeerStats, 0, len(device.Peers))
	for _, p := range device.Peers {
		endpoint := ""
		if p.Endpoint != nil {
			endpoint = p.Endpoint.String()
		}
		stats = append(stats, PeerStats{
			PublicKey:         p.PublicKey.String(),
			Endpoint:          endpoint,
			LastHandshakeTime: p.LastHandshakeTime,
			ReceiveBytes:      p.ReceiveBytes,
			TransmitBytes:     p.TransmitBytes,
		})
	}
	return stats, nil
}

func getPeerCIDRs(peers []Peer) []netip.Prefix {
	routes := make([]netip.Prefix, 0)
	for _, peer := range peers {
		for _, cidr := range peer.PodCIDRs {
			isIPv6 := cidr.Addr().Is6()
			if (isIPv6 && !config.NativeRoutingIPv6) || (!isIPv6 && !config.NativeRoutingIPv4) {
				routes = append(routes, cidr)
			}
		}
	}
	return util.SummarizeCIDRs(routes)
}

// routeKey identifies a route on the Wireguard link.
type routeKey struct {
	Table  int
	Prefix netip.Prefix
}

// familyOf returns the netlink address family of addr.
func familyOf(addr netip.Addr) int {
	if addr.Is6() {
		return netlink.FAMILY_V6
	}
	return netlink.FAMILY_V4
}

// symmetricFamilies returns the address families symmetric routing applies to
// on this node: those routed through the tunnel that the node has addresses
// in or peers with pod CIDRs in. The latter covers nodes without pods of
// a family (e.g. a control plane node without an IPv6 pod CIDR), whose host
// addresses pods on other nodes still connect to. Families nobody uses are
// left alone, so that e.g. a node with IPv6 disabled in the kernel in an
// IPv4-only cluster never touches IPv6 policy routing.
func symmetricFamilies(addresses []netip.Addr, peersCIDRs []netip.Prefix) map[int]bool {
	families := make(map[int]bool)
	if !config.SymmetricRoutingActive() {
		return families
	}
	used := slices.Clone(addresses)
	for _, cidr := range peersCIDRs {
		used = append(used, cidr.Addr())
	}
	for _, address := range used {
		if config.UsesTunnel(address.Is6()) {
			families[familyOf(address)] = true
		}
	}
	return families
}

// staleTables returns the routing tables that wigglenet's redundant policy
// routing rules point to, other than config.RoutingTable and the kernel's
// reserved tables: the previous ROUTING_TABLE after it was changed. Routes in
// them are removed along with the rules.
func staleTables(redundantRules []netlink.Rule) []int {
	var tables []int
	for _, r := range redundantRules {
		switch r.Table {
		case unix.RT_TABLE_UNSPEC, unix.RT_TABLE_DEFAULT, unix.RT_TABLE_MAIN, unix.RT_TABLE_LOCAL, config.RoutingTable:
			continue
		}
		if !slices.Contains(tables, r.Table) {
			tables = append(tables, r.Table)
		}
	}
	slices.Sort(tables)
	return tables
}

// desiredRoutes returns the routes the Wireguard link should have, with their
// scope.
//
// Routes to peer pod CIDRs go to the main table, or to config.RoutingTable
// for the families symmetric routing applies to, so that replies tagged with
// config.ReplyMark (which are looked up in the main table, see desiredRules)
// don't see them.
//
// We also need a host-scoped route for each local address, otherwise we will
// not be able to use the local IPv6 address as a source IP until a veth is
// attached. This is weird and for IPv4 it's not needed, but the ptp plugin does
// it too, so I guess it's necessary. These always stay in the main table.
func desiredRoutes(addresses []netip.Addr, peersCIDRs []netip.Prefix, symmetric map[int]bool) map[routeKey]netlink.Scope {
	desired := make(map[routeKey]netlink.Scope, len(peersCIDRs)+len(addresses))
	for _, cidr := range peersCIDRs {
		table := unix.RT_TABLE_MAIN
		if symmetric[familyOf(cidr.Addr())] {
			table = config.RoutingTable
		}
		desired[routeKey{Table: table, Prefix: cidr}] = netlink.SCOPE_UNIVERSE
	}
	for _, address := range addresses {
		desired[routeKey{Table: unix.RT_TABLE_MAIN, Prefix: util.SingleHostCIDR(address)}] = netlink.SCOPE_HOST
	}
	return desired
}

// planRoutes compares the routes on the Wireguard link with the desired ones.
//
// Routes in oldTables (see staleTables) are all redundant.
func (c *wireguardManager) planRoutes(addresses []netip.Addr, peersCIDRs []netip.Prefix, symmetric map[int]bool, oldTables []int) (missing, redundant []netlink.Route, err error) {
	linkIndex := c.link.Attrs().Index

	// Find all routes via the wireguard interface, in the main table and in our
	// own table. Both are always listed so that switching symmetric routing on
	// or off moves the routes between them.
	existingRoutes, err := netlink.RouteListFiltered(nl.FAMILY_ALL, &netlink.Route{LinkIndex: linkIndex}, netlink.RT_FILTER_OIF)
	if err != nil {
		return nil, nil, err
	}
	// config.Validate makes sure RoutingTable is neither main nor unspecified
	// (which would list every table), and staleTables leaves those out
	for _, table := range append([]int{config.RoutingTable}, oldTables...) {
		tableRoutes, err := linkRoutesInTable(linkIndex, table)
		if err != nil {
			return nil, nil, err
		}
		existingRoutes = append(existingRoutes, tableRoutes...)
	}

	existing := make(map[routeKey]netlink.Route)
	for _, route := range existingRoutes {
		if route.Dst == nil {
			continue
		}
		if prefix, ok := util.PrefixFromIPNet(*route.Dst); ok {
			existing[routeKey{Table: route.Table, Prefix: prefix}] = route
		}
	}

	for key, scope := range desiredRoutes(addresses, peersCIDRs, symmetric) {
		if _, ok := existing[key]; ok {
			delete(existing, key)
			continue
		}
		netlinkCIDR := util.PrefixToIPNet(key.Prefix)
		missing = append(missing, netlink.Route{
			Dst:       &netlinkCIDR,
			LinkIndex: linkIndex,
			Scope:     scope,
			Table:     key.Table,
		})
	}
	for _, route := range existing {
		redundant = append(redundant, route)
	}
	return missing, redundant, nil
}

// rtprotWigglenet tags the policy routing rules wigglenet owns, so that they
// can be told apart from everyone else's (and cleaned up after a change of
// table, mark or priority) without matching on their contents.
const rtprotWigglenet = 0x57

// ruleKey identifies a policy routing rule by the attributes we set.
type ruleKey struct {
	Family   int
	Priority int
	Table    int
	Mark     uint32
	Mask     uint32
}

func keyOfRule(r *netlink.Rule) ruleKey {
	key := ruleKey{Family: r.Family, Priority: r.Priority, Table: r.Table}
	if r.Mask != nil && *r.Mask != 0 {
		key.Mark, key.Mask = r.Mark, *r.Mask
	}
	return key
}

// desiredRules returns the policy routing rules for symmetric routing, for
// each address family it applies to (see symmetricFamilies):
//
//  1. Packets tagged with config.ReplyMark (replies to connections that
//     arrived outside the tunnel, see the firewall) are looked up in the main
//     table, which has no routes to peer pod CIDRs, so they leave the way the
//     connection came in.
//  2. Everything else is looked up in config.RoutingTable first, so that pod
//     traffic and the host's own connections to peer pods use the tunnel as
//     before. Lookups that don't match there continue to the main table.
func desiredRules(symmetric map[int]bool) []*netlink.Rule {
	rules := make([]*netlink.Rule, 0, 4)
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		if !symmetric[family] {
			continue
		}
		mark := netlink.NewRule()
		mark.Family = family
		mark.Priority = config.RulePriority
		mark.Table = unix.RT_TABLE_MAIN
		mark.Mark = config.ReplyMark
		mask := config.ReplyMark
		mark.Mask = &mask
		mark.Protocol = rtprotWigglenet
		rules = append(rules, mark)

		table := netlink.NewRule()
		table.Family = family
		table.Priority = config.RulePriority + 1
		table.Table = config.RoutingTable
		table.Protocol = rtprotWigglenet
		rules = append(rules, table)
	}
	return rules
}

// planRules compares wigglenet's policy routing rules with the desired ones.
func planRules(symmetric map[int]bool) (missing []*netlink.Rule, redundant []netlink.Rule, err error) {
	// Rules of all families the kernel supports, in one dump: asking for a
	// family whose support is disabled (e.g. ipv6.disable=1) is an error.
	rules, err := netlink.RuleList(netlink.FAMILY_ALL)
	if err != nil {
		return nil, nil, err
	}
	existing := make(map[ruleKey]netlink.Rule)
	for _, r := range rules {
		if r.Protocol != rtprotWigglenet {
			continue
		}
		existing[keyOfRule(&r)] = r
	}

	for _, r := range desiredRules(symmetric) {
		key := keyOfRule(r)
		if _, ok := existing[key]; ok {
			delete(existing, key)
			continue
		}
		missing = append(missing, r)
	}
	for _, r := range existing {
		redundant = append(redundant, r)
	}
	return missing, redundant, nil
}

// reconcileRouting brings the routes on the Wireguard link and wigglenet's
// policy routing rules to the desired state. Additions happen before removals
// so that, while symmetric routing is switched on or off (and routes move
// between the main table and config.RoutingTable), every peer pod CIDR stays
// reachable through the tunnel: a route is added to its new table before it
// is removed from the old one, and the rule pointing at config.RoutingTable
// exists for as long as routes are there.
//
// Routes in a previous ROUTING_TABLE are removed before the rules pointing to
// it.
func (c *wireguardManager) reconcileRouting(logger klog.Logger, addresses []netip.Addr, peersCIDRs []netip.Prefix) error {
	symmetric := symmetricFamilies(addresses, peersCIDRs)
	missingRules, redundantRules, err := planRules(symmetric)
	if err != nil {
		return err
	}
	missingRoutes, redundantRoutes, err := c.planRoutes(addresses, peersCIDRs, symmetric, staleTables(redundantRules))
	if err != nil {
		return err
	}

	for _, v := range missingRules {
		logger.Info("adding routing rule", "rule", v)
		if err := netlink.RuleAdd(v); err != nil {
			return err
		}
	}
	for _, v := range missingRoutes {
		logger.Info("adding route", "route", v)
		if err := netlink.RouteAdd(&v); err != nil {
			return err
		}
	}
	for _, v := range redundantRoutes {
		logger.Info("removing route", "route", v)
		if err := netlink.RouteDel(&v); err != nil {
			return err
		}
	}
	for _, v := range redundantRules {
		logger.Info("removing routing rule", "rule", v)
		if err := netlink.RuleDel(&v); err != nil {
			return err
		}
	}

	return nil
}

// linkRoutesInTable lists the routes via the given link in a routing table.
func linkRoutesInTable(linkIndex, table int) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(nl.FAMILY_ALL,
		&netlink.Route{LinkIndex: linkIndex, Table: table},
		netlink.RT_FILTER_OIF|netlink.RT_FILTER_TABLE)
}

// RemoveSymmetricRouting removes the policy routing rules installed for
// symmetric routing, and the routes via the Wireguard link in the tables they
// point to. It is for modes that don't use the tunnel at all (firewall-only,
// native routing for both families), where no manager runs to reconcile them:
// left behind, the rules would keep sending pod traffic into the tunnel.
func RemoveSymmetricRouting(logger klog.Logger) error {
	_, rules, err := planRules(nil)
	if err != nil {
		return err
	}

	// The routes disappear with the link, if it's gone
	if link, err := netlink.LinkByName(config.WGLinkName); err == nil {
		tables := staleTables(rules)
		if !slices.Contains(tables, config.RoutingTable) {
			tables = append(tables, config.RoutingTable)
		}
		for _, table := range tables {
			routes, err := linkRoutesInTable(link.Attrs().Index, table)
			if err != nil {
				return err
			}
			for _, route := range routes {
				logger.Info("removing route", "route", route)
				if err := netlink.RouteDel(&route); err != nil {
					return err
				}
			}
		}
	}

	for _, rule := range rules {
		logger.Info("removing routing rule", "rule", rule)
		if err := netlink.RuleDel(&rule); err != nil {
			return err
		}
	}
	return nil
}

func (c *wireguardManager) reconcileAddresses(logger klog.Logger, addresses []netip.Addr) error {
	existingAddresses, err := netlink.AddrList(c.link, nl.FAMILY_ALL)
	if err != nil {
		return err
	}

	redundant := make(map[netip.Prefix]netlink.Addr)
	for _, addr := range existingAddresses {
		if prefix, ok := util.PrefixFromIPNet(*addr.IPNet); ok {
			redundant[prefix] = addr
		}
	}

	missing := make([]netlink.Addr, 0)
	for _, desiredAddr := range addresses {
		cidr := util.SingleHostCIDR(desiredAddr)
		if _, ok := redundant[cidr]; ok {
			delete(redundant, cidr)
		} else {
			ipNet := util.PrefixToIPNet(cidr)
			missing = append(missing, netlink.Addr{
				IPNet: &ipNet,
			})
		}
	}

	for _, v := range missing {
		logger.Info("adding address", "address", v)
		if err := netlink.AddrAdd(c.link, &v); err != nil {
			return err
		}
	}

	for _, v := range redundant {
		logger.Info("removing address", "address", v)
		if err := netlink.AddrDel(c.link, &v); err != nil {
			return err
		}
	}

	return nil
}

func peerNeedsUpdate(existingPeer *wgtypes.PeerConfig, peer *Peer, presharedKey wgtypes.Key) bool {
	// Compare AllowedIPs as a set, not positionally: the kernel may return them
	// in a different order than we configured them, and the desired set is also
	// assembled from independently-ordered sources. A positional comparison would
	// report a spurious change on every reconcile and re-issue ConfigureDevice.
	desired := make(map[netip.Prefix]struct{}, len(peer.PodCIDRs)+len(peer.NodeCIDRs))
	for _, p := range peer.PodCIDRs {
		desired[p] = struct{}{}
	}
	for _, p := range peer.NodeCIDRs {
		desired[p] = struct{}{}
	}

	if len(existingPeer.AllowedIPs) != len(desired) {
		return true
	}

	for _, allowedIP := range existingPeer.AllowedIPs {
		existingPrefix, ok := util.PrefixFromIPNet(allowedIP)
		if !ok {
			return true
		}
		if _, found := desired[existingPrefix]; !found {
			return true
		}
	}

	if existingPeer.PresharedKey == nil || *existingPeer.PresharedKey != presharedKey {
		return true
	}

	if existingPeer.Endpoint == nil {
		return true
	}

	endpointAddr, _ := netip.AddrFromSlice(existingPeer.Endpoint.IP)
	if endpointAddr.Unmap() != peer.Endpoint || existingPeer.Endpoint.Port != config.WGPort {
		return true
	}

	return false
}

func createPeerChangeset(logger klog.Logger, existingPeers []wgtypes.Peer, desiredPeers []Peer, presharedKey wgtypes.Key) []wgtypes.PeerConfig {
	changeset := make(map[wgtypes.Key]wgtypes.PeerConfig)
	for _, peer := range existingPeers {
		existingKey := peer.PresharedKey
		changeset[peer.PublicKey] = wgtypes.PeerConfig{
			PublicKey:         peer.PublicKey,
			Remove:            true,
			AllowedIPs:        peer.AllowedIPs,
			Endpoint:          peer.Endpoint,
			PresharedKey:      &existingKey,
			ReplaceAllowedIPs: true,
		}
	}

	for _, peer := range desiredPeers {
		var peerConfig wgtypes.PeerConfig
		var ok bool
		if peerConfig, ok = changeset[peer.PublicKey]; ok {
			if !peerNeedsUpdate(&peerConfig, &peer, presharedKey) {
				delete(changeset, peer.PublicKey)
				continue
			}
			peerConfig.Remove = false
			peerConfig.UpdateOnly = true
		} else {
			peerConfig = wgtypes.PeerConfig{}
		}

		peerConfig.PublicKey = peer.PublicKey
		// Always set, so that a zero key removes one the peer had
		peerConfig.PresharedKey = &presharedKey
		peerConfig.Endpoint = &net.UDPAddr{IP: peer.Endpoint.AsSlice(), Port: config.WGPort}
		peerConfig.AllowedIPs = util.PrefixesToIPNets(peer.PodCIDRs)
		peerConfig.AllowedIPs = append(peerConfig.AllowedIPs, util.PrefixesToIPNets(peer.NodeCIDRs)...)

		changeset[peer.PublicKey] = peerConfig
	}

	peerConfigs := make([]wgtypes.PeerConfig, 0)
	for _, v := range changeset {
		if v.Remove {
			logger.Info("removing peer", "publicKey", v.PublicKey.String())
		} else if v.UpdateOnly {
			logger.Info("updating peer", "publicKey", v.PublicKey.String())
		} else {
			logger.Info("adding peer", "publicKey", v.PublicKey.String())
		}
		peerConfigs = append(peerConfigs, v)
	}

	return peerConfigs
}

func (c *wireguardManager) reconcileWireguardPeers(logger klog.Logger, peers []Peer) error {
	device, err := c.wgctrl.Device(c.link.Attrs().Name)
	if err != nil {
		return err
	}

	peerConfigs := createPeerChangeset(logger, device.Peers, peers, c.presharedKey)

	if len(peerConfigs) > 0 {
		if err := c.wgctrl.ConfigureDevice(device.Name, wgtypes.Config{
			PrivateKey: &c.privateKey,
			ListenPort: &config.WGPort,
			Peers:      peerConfigs,
		}); err != nil {
			return err
		}
	}

	return nil
}

func (c *wireguardManager) reconcileMTU(logger klog.Logger, mtu int) error {
	if mtu == 0 {
		return nil
	}

	// Re-read the link: the cached attributes are from when it was created.
	link, err := netlink.LinkByIndex(c.link.Attrs().Index)
	if err != nil {
		return err
	}
	if link.Attrs().MTU == mtu {
		return nil
	}

	logger.Info("setting MTU", "device", link.Attrs().Name, "from", link.Attrs().MTU, "to", mtu)
	return netlink.LinkSetMTU(link, mtu)
}

func (c *wireguardManager) ApplyConfiguration(ctx context.Context, config *WireguardConfig, logger klog.Logger) error {
	if reflect.DeepEqual(config, c.lastAppliedConfig) {
		return nil
	}

	logger.Info("applying new Wireguard configuration")
	if err := c.reconcileMTU(logger, config.MTU); err != nil {
		return err
	}

	if err := c.reconcileWireguardPeers(logger, config.Peers); err != nil {
		return err
	}

	if err := c.reconcileAddresses(logger, config.Addresses); err != nil {
		return err
	}

	peersCIDRs := getPeerCIDRs(config.Peers)
	if err := c.reconcileRouting(logger, config.Addresses, peersCIDRs); err != nil {
		return err
	}

	c.lastAppliedConfig = config
	return nil
}

func ensureWgLink(ctx context.Context) (netlink.Link, error) {
	logger := klog.FromContext(ctx)
	link, err := netlink.LinkByName(config.WGLinkName)
	if _, ok := err.(netlink.LinkNotFoundError); ok {
		logger.Info("device does not exist, creating it", "device", config.WGLinkName)
		newLink := wireguardLink{LinkAttrs: netlink.LinkAttrs{Name: config.WGLinkName}}
		if err := netlink.LinkAdd(&newLink); err != nil {
			return nil, err
		}
		link, _ = netlink.LinkByName(config.WGLinkName)
	} else if err != nil {
		return nil, err
	} else if link.Type() != "wireguard" {
		return nil, fmt.Errorf("interface %q is not of wireguard type", config.WGLinkName)
	}

	if err := netlink.LinkSetUp(link); err != nil {
		return nil, err
	}

	return link, nil
}

func ensurePrivateKey(ctx context.Context) (*wgtypes.Key, error) {
	logger := klog.FromContext(ctx)
	privateKey := wgtypes.Key{}

	file, err := os.Open(config.PrivateKeyFilename)
	if os.IsNotExist(err) {
		logger.Info("wireguard private key not found, generating a new one")
		privateKey, err = wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}

		// Private key should only be readable by root
		file, err = os.OpenFile(config.PrivateKeyFilename, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
		if err != nil {
			return nil, err
		}
		defer file.Close()

		encoder := base64.NewEncoder(base64.StdEncoding, file)

		if _, err := encoder.Write(privateKey[:]); err != nil {
			return nil, err
		}
		if err := encoder.Close(); err != nil {
			return nil, err
		}
		if err := file.Sync(); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		defer file.Close()

		decoder := base64.NewDecoder(base64.StdEncoding, file)

		if len, err := io.ReadAtLeast(decoder, privateKey[:], wgtypes.KeyLen); err != nil {
			return nil, err
		} else if len != wgtypes.KeyLen {
			return nil, fmt.Errorf("key of invalid length %d", len)
		}
	}

	return &privateKey, nil
}

// loadPresharedKey reads the cluster-wide pre-shared key. If the file is
// missing, it returns the zero key, which means no pre-shared key.
func loadPresharedKey(ctx context.Context) (wgtypes.Key, error) {
	logger := klog.FromContext(ctx)

	content, err := os.ReadFile(config.PSKFilename)
	if errors.Is(err, os.ErrNotExist) {
		logger.Info("no WireGuard pre-shared key found", "path", config.PSKFilename)
		return wgtypes.Key{}, nil
	} else if err != nil {
		return wgtypes.Key{}, err
	}

	key, err := wgtypes.ParseKey(strings.TrimSpace(string(content)))
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("invalid WireGuard pre-shared key in %s: %w", config.PSKFilename, err)
	}
	logger.Info("using WireGuard pre-shared key", "path", config.PSKFilename)
	return key, nil
}

func NewManager(ctx context.Context) (Manager, error) {
	privateKey, err := ensurePrivateKey(ctx)
	if err != nil {
		return nil, err
	}

	presharedKey, err := loadPresharedKey(ctx)
	if err != nil {
		return nil, err
	}

	client, err := wgctrl.New()
	if err != nil {
		return nil, err
	}

	link, err := ensureWgLink(ctx)
	if err != nil {
		return nil, err
	}

	controller := wireguardManager{
		wgctrl:       *client,
		privateKey:   *privateKey,
		link:         link,
		publicKey:    privateKey.PublicKey(),
		presharedKey: presharedKey,
	}

	return &controller, nil
}
