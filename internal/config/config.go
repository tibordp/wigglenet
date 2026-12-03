package config

import (
	"fmt"
	"os"
	"strconv"
)

type PodCIDRSource string

const (
	SourceNone       PodCIDRSource = "none"
	SourceSpec       PodCIDRSource = "spec"
	SourceFile       PodCIDRSource = "file"
	SourceExpression PodCIDRSource = "expression"
)

type FirewallBackend string

const (
	BackendNftables FirewallBackend = "nftables"
	BackendIptables FirewallBackend = "iptables"
)

type IPFamily string

const (
	IPv4Family      IPFamily = "ipv4"
	IPv6Family      IPFamily = "ipv6"
	DualStackFamily IPFamily = "dualstack"
)

var (
	CurrentNodeName string = os.Getenv("NODE_NAME")

	// Wireguard network settings
	WGLinkName         string = GetEnvOrDefault("WIGGLENET_IFACE_NAME", "wigglenet")
	WGPort             int    = GetEnvOrDefaultInt("WIGGLENET_WG_PORT", 24601)
	PrivateKeyFilename string = GetEnvOrDefault("WIGGLENET_PRIVKEY_PATH", "/etc/wigglenet/private.key")

	// Cluster-wide WireGuard pre-shared key (base64, as from `wg genpsk`),
	// normally a mounted Secret. Read once at startup; if the file is missing,
	// no pre-shared key is used.
	PSKFilename string = GetEnvOrDefault("WIGGLENET_PSK_PATH", "/etc/wigglenet-psk/psk")

	// Which IP family to use for the tunnel (relevant for dual-stack clusters)
	WireguardIPFamily IPFamily = IPFamily(GetEnvOrDefault("WG_IP_FAMILY", "dualstack"))

	// CNI settings
	CniConfigPath string = GetEnvOrDefault("CNI_CONFIG_PATH", "/etc/cni/net.d/10-wigglenet.conflist")

	// Firewall settings
	MasqueradeIPv4 bool = GetEnvOrDefaultBool("MASQUERADE_IPV4", true)
	FilterIPv4     bool = GetEnvOrDefaultBool("FILTER_IPV4", false)
	MasqueradeIPv6 bool = GetEnvOrDefaultBool("MASQUERADE_IPV6", true)
	FilterIPv6     bool = GetEnvOrDefaultBool("FILTER_IPV6", false)

	// Auto detection of node IP. Take addresses from these comma-separated to be used as node's IP
	// addresses. This option is mainly to work around limitations of kubelet and many cloud controllers
	// that only set a single IP for dual-stack nodes.
	NodeIPInterfaces string = GetEnvOrDefault("NODE_IP_INTERFACES", "")

	// Do not install Wireguard and CNI configuration, instead only install firewall rules
	FirewallOnly bool = GetEnvOrDefaultBool("FIREWALL_ONLY", false)

	// Native routing. Wireguard tunnel will not be used for the specified address families
	NativeRoutingIPv6 bool = GetEnvOrDefaultBool("NATIVE_ROUTING_IPV6", false)
	NativeRoutingIPv4 bool = GetEnvOrDefaultBool("NATIVE_ROUTING_IPV4", false)

	NativeRouting = NativeRoutingIPv4 && NativeRoutingIPv6 // Completely disable Wireguard functionality if both are set

	// Symmetric routing: replies to connections that reached this node outside
	// the Wireguard tunnel (e.g. a pod on another node connecting to this node's
	// host address) leave outside the tunnel too, instead of being pulled into
	// it by the routes to peer pod CIDRs. Without it, stateful firewalls in the
	// underlying network see only one direction of such connections.
	//
	// It only affects connections whose source is routed through the tunnel,
	// which never happens for masqueraded address families. For families that
	// are not masqueraded, it requires the underlying network to route each
	// node's pod CIDR to it.
	SymmetricRouting bool = GetEnvOrDefaultBool("SYMMETRIC_ROUTING", true)

	// Routing table that holds the routes to peer pod CIDRs when symmetric
	// routing is enabled (they live in the main table otherwise). Must not be
	// one of the kernel's reserved tables (see Validate).
	RoutingTable int = GetEnvOrDefaultInt("ROUTING_TABLE", 24601)

	// Firewall mark bits used to tag connections that arrived outside the tunnel,
	// and their replies. Must not overlap with marks used by other components
	// (kube-proxy uses 0x4000 and 0x8000, Tailscale 0xff0000).
	ReplyMark uint32 = GetEnvOrDefaultUint32("REPLY_MARK", 0x1000000)

	// Priority of the first of the two policy routing rules used for symmetric
	// routing; the second one uses the next priority. Must be lower than the
	// main table's rule (32766).
	RulePriority int = GetEnvOrDefaultInt("RULE_PRIORITY", 31900)

	// Where to take the node's pod CIDRs from per address family
	PodCIDRSourceIPv4 PodCIDRSource = PodCIDRSource(GetEnvOrDefault("POD_CIDR_SOURCE_IPV4", string(SourceSpec)))
	PodCIDRSourceIPv6 PodCIDRSource = PodCIDRSource(GetEnvOrDefault("POD_CIDR_SOURCE_IPV6", string(SourceSpec)))

	// Where to take the pod CIDRs from, if mode is "file"
	PodCidrSourceFilename string = os.Getenv("POD_CIDR_SOURCE_PATH")

	// CEL expression deriving pod CIDRs from interface/node state, if mode is "expression".
	// POD_CIDR_EXPRESSION_PATH (a file, e.g. mounted from a ConfigMap) takes
	// precedence over the inline POD_CIDR_EXPRESSION.
	PodCidrExpression     string = os.Getenv("POD_CIDR_EXPRESSION")
	PodCidrExpressionPath string = os.Getenv("POD_CIDR_EXPRESSION_PATH")

	// Enable NetworkPolicy support
	EnableNetworkPolicy bool = GetEnvOrDefaultBool("ENABLE_NETWORK_POLICY", true)

	// Firewall backend: "nftables" (default) or "iptables"
	FirewallBackendMode FirewallBackend = FirewallBackend(GetEnvOrDefault("FIREWALL_BACKEND", string(BackendNftables)))

	// Metrics settings
	EnableMetrics      bool   = GetEnvOrDefaultBool("ENABLE_METRICS", false)
	MetricsBindAddr    string = GetEnvOrDefault("METRICS_BIND_ADDR", ":9091")
	MetricsTLSCertFile string = GetEnvOrDefault("METRICS_TLS_CERT_FILE", "")
	MetricsTLSKeyFile  string = GetEnvOrDefault("METRICS_TLS_KEY_FILE", "")
	MetricsTLSClientCA string = GetEnvOrDefault("METRICS_TLS_CLIENT_CA_FILE", "")

	// Readiness file, created once firewall rules are synced (empty to disable)
	ReadyFile string = GetEnvOrDefault("READY_FILE", "/run/wigglenet-ready")

	// Flowtable (fastpath) settings - nftables backend only
	EnableFlowtable          bool   = GetEnvOrDefaultBool("ENABLE_FLOWTABLE", false)
	FlowtableDevices         string = GetEnvOrDefault("FLOWTABLE_DEVICES", "")
	FlowtablePacketThreshold int    = GetEnvOrDefaultInt("FLOWTABLE_PACKET_THRESHOLD", 128)

	// MTU of the WireGuard interface and pod interfaces. 0 (default) derives it
	// from the MTU of the interfaces carrying the node's addresses.
	MTU int = GetEnvOrDefaultInt("MTU", 0)
)

func GetEnvOrDefault(name string, fallback string) string {
	if val, ok := os.LookupEnv(name); ok {
		return val
	}
	return fallback
}

func GetEnvOrDefaultInt(name string, fallback int) int {
	if val, ok := os.LookupEnv(name); ok {
		if intVal, err := strconv.Atoi(val); err == nil {
			return intVal
		}
	}
	return fallback
}

// GetEnvOrDefaultUint32 parses a non-zero 32-bit value, accepting a base
// prefix (e.g. "0x1000000").
func GetEnvOrDefaultUint32(name string, fallback uint32) uint32 {
	if val, ok := os.LookupEnv(name); ok {
		if parsed, err := strconv.ParseUint(val, 0, 32); err == nil && parsed != 0 {
			return uint32(parsed)
		}
	}
	return fallback
}

// SymmetricRoutingActive reports whether symmetric routing applies: it is
// enabled and the Wireguard tunnel is in use for at least one address family.
func SymmetricRoutingActive() bool {
	return SymmetricRouting && !FirewallOnly && !NativeRouting
}

// UsesTunnel reports whether pod traffic of the given address family goes
// through the Wireguard tunnel.
func UsesTunnel(ipv6 bool) bool {
	if FirewallOnly {
		return false
	}
	if ipv6 {
		return !NativeRoutingIPv6
	}
	return !NativeRoutingIPv4
}

// Kernel routing tables that ROUTING_TABLE must not name: unspecified (which
// matches every table when listing routes), default, main and local.
const (
	rtTableUnspec  = 0
	rtTableDefault = 253
	rtTableMain    = 254
	rtTableLocal   = 255

	// Priority of the kernel's rule for the main table
	mainRulePriority = 32766
)

// Validate checks the settings that would otherwise silently break routing.
func Validate() error {
	switch {
	case RoutingTable <= rtTableUnspec || int64(RoutingTable) > 0xffffffff:
		return fmt.Errorf("ROUTING_TABLE must be between 1 and 4294967295, got %d", RoutingTable)
	case RoutingTable == rtTableDefault || RoutingTable == rtTableMain || RoutingTable == rtTableLocal:
		return fmt.Errorf("ROUTING_TABLE must not be a reserved table (253, 254, 255), got %d", RoutingTable)
	}
	// Both rules (RULE_PRIORITY and the next one) must come before the main table's
	if RulePriority < 1 || RulePriority+1 >= mainRulePriority {
		return fmt.Errorf("RULE_PRIORITY must be between 1 and %d, got %d", mainRulePriority-2, RulePriority)
	}
	return nil
}

func GetEnvOrDefaultBool(name string, fallback bool) bool {
	if val, ok := os.LookupEnv(name); ok {
		if boolVal, err := strconv.ParseBool(val); err == nil {
			return boolVal
		}
	}
	return fallback
}
