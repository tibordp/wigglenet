package controller

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/tibordp/wigglenet/internal/config"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/klog/v2/ktesting"
)

func mtuTestNode(nodeIPs string) *v1.Node {
	return &v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node1",
			Annotations: map[string]string{
				"wigglenet/node-ips":  nodeIPs,
				"wigglenet/pod-cidrs": `["2001:db8:1::/64","10.244.0.0/24"]`,
			},
		},
	}
}

func TestPodMTU(t *testing.T) {
	origMTU := config.MTU
	origNative := config.NativeRouting
	origFamily := config.WireguardIPFamily
	defer func() {
		config.MTU = origMTU
		config.NativeRouting = origNative
		config.WireguardIPFamily = origFamily
	}()

	const dualStackIPs = `["192.168.0.1", "2001:db8::1"]`

	tests := []struct {
		name      string
		nodeIPs   string
		family    config.IPFamily
		native    bool
		override  int
		underlay  int
		lookupErr error
		wantMTU   int
		wantAddrs []string // addresses passed to the underlay lookup; nil = no lookup
	}{
		{
			name:      "dual-stack uses IPv6 overhead",
			nodeIPs:   dualStackIPs,
			family:    config.DualStackFamily,
			underlay:  1500,
			wantMTU:   1420,
			wantAddrs: []string{"192.168.0.1", "2001:db8::1"},
		},
		{
			name:      "IPv4 tunnel uses IPv4 overhead and only IPv4 addresses",
			nodeIPs:   dualStackIPs,
			family:    config.IPv4Family,
			underlay:  1460,
			wantMTU:   1400,
			wantAddrs: []string{"192.168.0.1"},
		},
		{
			name:      "IPv6 tunnel uses only IPv6 addresses",
			nodeIPs:   dualStackIPs,
			family:    config.IPv6Family,
			underlay:  1450,
			wantMTU:   1370,
			wantAddrs: []string{"2001:db8::1"},
		},
		{
			name:      "IPv4-only node in dual-stack mode uses IPv4 overhead",
			nodeIPs:   `["192.168.0.1"]`,
			family:    config.DualStackFamily,
			underlay:  1500,
			wantMTU:   1440,
			wantAddrs: []string{"192.168.0.1"},
		},
		{
			name:      "native routing gets the underlay MTU",
			nodeIPs:   dualStackIPs,
			family:    config.DualStackFamily,
			native:    true,
			underlay:  1460,
			wantMTU:   1460,
			wantAddrs: []string{"192.168.0.1", "2001:db8::1"},
		},
		{
			name:     "override skips detection",
			nodeIPs:  dualStackIPs,
			family:   config.DualStackFamily,
			override: 1380,
			wantMTU:  1380,
		},
		{
			name:      "detection failure leaves MTU unset",
			nodeIPs:   dualStackIPs,
			family:    config.DualStackFamily,
			lookupErr: errors.New("no interface"),
			wantMTU:   0,
			wantAddrs: []string{"192.168.0.1", "2001:db8::1"},
		},
		{
			name:    "missing node addresses leave MTU unset",
			nodeIPs: ``,
			family:  config.DualStackFamily,
			wantMTU: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, ctx := ktesting.NewTestContext(t)
			config.MTU = tt.override
			config.NativeRouting = tt.native
			config.WireguardIPFamily = tt.family

			var gotAddrs []string
			c := &controller{
				linkMTU: func(addrs []netip.Addr) (int, error) {
					for _, a := range addrs {
						gotAddrs = append(gotAddrs, a.String())
					}
					return tt.underlay, tt.lookupErr
				},
			}

			assert.Equal(t, tt.wantMTU, c.podMTU(ctx, mtuTestNode(tt.nodeIPs)))
			assert.Equal(t, tt.wantAddrs, gotAddrs)
		})
	}
}
