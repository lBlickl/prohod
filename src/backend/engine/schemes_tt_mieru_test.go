package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/stretchr/testify/require"
)

// The app-side protocol table knows the schemes of TrustTunnel and Mieru and maps them to
// the outbound types of the engine, so member protocol filters and TestLinkProtocols agree.
func TestTrustTunnelAndMieruSchemes(t *testing.T) {
	require.Equal(t, "trusttunnel", model.ProtocolName("tt"))
	require.Equal(t, "trusttunnel", model.LinkProtocol("tt://?abc#TT"))
	require.Equal(t, "mieru", model.LinkProtocol("mieru://AAAA"))
	require.Equal(t, "mieru", model.LinkProtocol("mierus://u:p@example.com?profile=p&port=443&protocol=TCP#M"))
	require.Contains(t, model.Protocols, "trusttunnel")
	require.Contains(t, model.Protocols, "mieru")
	require.NotNil(t, outboundOptions("trusttunnel"))
	require.NotNil(t, outboundOptions("mieru"))

	// tt reaches the TrustTunnel decoder (its own specific refusal, not "unsupported link type")
	_, _, err := DecodeLink("tt://?not-valid-base64")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "unsupported link type")
	require.Contains(t, strings.ToLower(err.Error()), "trusttunnel")

	// mierus in URL fields decodes to a mieru outbound wherever with_mieru is compiled in
	content, _, err := DecodeLink("mierus://user:pass@example.com:8443?profile=p&port=8443&protocol=TCP#Mieru%20One")
	if err != nil {
		require.NotContains(t, err.Error(), "unsupported link type")
		return
	}
	fields := map[string]any{}
	require.NoError(t, json.Unmarshal(content, &fields))
	require.Equal(t, "mieru", fields["type"])
	require.Equal(t, "Mieru One", fields["tag"])
	require.Equal(t, "user", fields["username"])
	require.Equal(t, "example.com", fields["server"])
	require.Equal(t, "TCP", fields["transport"])
}
