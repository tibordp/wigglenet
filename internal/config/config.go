package config

import (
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

func GetEnvOrDefaultBool(name string, fallback bool) bool {
	if val, ok := os.LookupEnv(name); ok {
		if boolVal, err := strconv.ParseBool(val); err == nil {
			return boolVal
		}
	}
	return fallback
}
