package subscription

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSingBoxExtendedOutboundLinks(t *testing.T) {
	t.Parallel()
	body := []byte(`{"outbounds":[
		{"type":"trusttunnel","tag":"tt","server":"tt.example.net","server_port":8443,"username":"user","password":"p:@?","quic":false,"tls":{"enabled":true,"server_name":"sni.example.net","insecure":true}},
		{"type":"mieru","tag":"mi","server":"mi.example.net","server_port":2012,"transport":"TCP","username":"mu","password":"mp","mtu":1400}
	]}`)
	list, err := ParseList(context.Background(), body, realCodec)
	require.NoError(t, err)
	require.Equal(t, FormatSingBox, list.Format)
	require.Len(t, list.Servers, 2)
	tt := list.Servers[0]
	require.True(t, tt.Usable(), tt.Reason)
	require.Equal(t, "trusttunnel", outboundMap(t, tt)["type"])
	require.Equal(t, "tt.example.net", outboundMap(t, tt)["server"])
	mi := list.Servers[1]
	require.True(t, mi.Usable(), mi.Reason)
	require.Equal(t, "mieru", outboundMap(t, mi)["type"])
	require.Equal(t, "mu", outboundMap(t, mi)["username"])
}

func TestVLESSFlowProblem(t *testing.T) {
	t.Parallel()
	badFlow := convertSingBox([]byte(`{"type":"vless","server":"a.example","server_port":443,"uuid":"c0ffee00-0000-4000-8000-000000000042","flow":"xtls-rprx-vision","transport":{"type":"ws"}}`), "vless", "bad", nil, realCodec)
	require.False(t, badFlow.Usable())
	require.Contains(t, badFlow.Reason, "flow")
	require.Empty(t, badFlow.Link)
	require.NotEmpty(t, vlessFlowProblem(map[string]any{"flow": "xtls-rprx-vision"}))
	require.Empty(t, vlessFlowProblem(map[string]any{
		"flow":       "xtls-rprx-vision",
		"transport":  map[string]any{"type": "ws"},
		"tls":        map[string]any{"enabled": true},
		"encryption": "mlkem768x25519plus.native.0rtt.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}))
}
