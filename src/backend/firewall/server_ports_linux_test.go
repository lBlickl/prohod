package firewall

import (
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestServerInputMatches(t *testing.T) {
	groups := []dataplane.ServerPortGroup{
		{TCPPorts: []uint16{8443, 443, 443}, UDPPorts: []uint16{8443}, Interfaces: []string{"pppoe-wan", "br-lan"}},
		{UDPPorts: []uint16{443}, Interfaces: []string{"br-lan"}},
		{TCPPorts: []uint16{9443}, Interfaces: []string{"bad iface;"}},
		{TCPPorts: []uint16{0}},
	}
	matches := serverInputMatches(groups)
	// valid: (tcp,443,br-lan), (tcp,443,pppoe-wan), (udp,443,br-lan), (tcp,8443,...), (udp,8443,...)
	require.Len(t, matches, 7)
	seen := map[serverInputMatch]int{}
	for _, m := range matches {
		seen[m]++
	}
	require.Len(t, seen, 7, "duplicates removed")
	// first entries sorted by protocol (17 tcp=6 before udp=17? unix.IPPROTO_TCP=6, UDP=17)
	require.Equal(t, byte(unix.IPPROTO_TCP), matches[0].Protocol)
	require.Equal(t, uint16(443), matches[0].Port)
}

func TestServerPortsInputChainKernel(t *testing.T) {
	needNft(t)
	_ = Remove()
	defer Remove()

	plan := &Plan{
		Intent: dataplane.Intent{
			Interfaces: []string{"lo"},
			ServerPorts: []dataplane.ServerPortGroup{
				{TCPPorts: []uint16{23456}, UDPPorts: []uint16{23456}, Interfaces: []string{"lo"}},
			},
		},
	}
	require.NoError(t, Apply(plan))
	text := nft(t, "list", "table", "inet", tableName)
	require.Contains(t, text, inputServersChain)
	require.Contains(t, text, "23456")
	require.Contains(t, text, "hook input")
	require.True(t, strings.Contains(text, "priority filter - 10") || strings.Contains(text, "priority -10"))
	require.True(t, strings.Contains(text, "accept"))

	// Removing ServerPorts replaces the table atomically and drops the chain and ports.
	plan2 := &Plan{Intent: dataplane.Intent{Interfaces: []string{"lo"}}}
	require.NoError(t, Update(plan, plan2))
	text = nft(t, "list", "table", "inet", tableName)
	require.NotContains(t, text, inputServersChain)
}
