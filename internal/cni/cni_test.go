package cni

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ptpConf(t *testing.T, inputs CNIConfig) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, writeCNIConfig(&buf, inputs))

	var conf struct {
		Plugins []map[string]any `json:"plugins"`
	}
	require.NoError(t, json.Unmarshal(buf.Bytes(), &conf))
	require.NotEmpty(t, conf.Plugins)
	require.Equal(t, "ptp", conf.Plugins[0]["type"])
	return conf.Plugins[0]
}

func TestWriteCNIConfigMTU(t *testing.T) {
	podCIDRs := []netip.Prefix{netip.MustParsePrefix("10.244.0.0/24")}

	ptp := ptpConf(t, CNIConfig{PodCIDRs: podCIDRs, MTU: 1420})
	assert.Equal(t, float64(1420), ptp["mtu"])

	// Without a detected MTU the key is omitted, leaving ptp's default.
	ptp = ptpConf(t, CNIConfig{PodCIDRs: podCIDRs})
	assert.NotContains(t, ptp, "mtu")
}
