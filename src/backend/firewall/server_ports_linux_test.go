package firewall

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/stretchr/testify/require"
)

func TestServerPortsFw4IncludeKernel(t *testing.T) {
	needNft(t)

	// Simulate fw4's chain input: policy drop, no loopback accept, include placed inside
	// the chain body (as fw4's ruleset.uc renders chain-prepend includes).
	const table = "pdk_srvfw_inc_test"
	_ = exec.Command("nft", "delete", "table", "inet", table).Run()
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", table).Run() })

	groups := []dataplane.ServerPortGroup{
		{TCPPorts: []uint16{23456}, UDPPorts: []uint16{23457}, Interfaces: []string{"lo"}},
	}
	path := filepath.Join(t.TempDir(), "31-prohod-servers.nft")
	require.NoError(t, os.WriteFile(path, []byte(ServerPortsIncludeContent(groups)), 0o644))

	ruleset := filepath.Join(t.TempDir(), "ruleset.nft")
	content := fmt.Sprintf("table inet %s {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tinclude %q\n\t}\n}\n", table, path)
	require.NoError(t, os.WriteFile(ruleset, []byte(content), 0o644))
	nft(t, "-f", ruleset)

	listing := nft(t, "list", "chain", "inet", table, "input")
	require.Contains(t, listing, "policy drop")
	require.Contains(t, listing, "counter packets")
	require.Contains(t, listing, " accept")
	require.NotContains(t, listing, "input_servers")

	// A listed UDP port reaches a bound local socket despite fw4's policy drop...
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23457})
	require.NoError(t, err)
	defer conn.Close()
	sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23457})
	require.NoError(t, err)
	defer sender.Close()
	_, err = sender.Write([]byte("prohod-server-open"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 64)
	n, _, err := conn.ReadFromUDP(buf)
	require.NoError(t, err, "listed UDP port must pass the chain-pre include before policy drop")
	require.Equal(t, "prohod-server-open", string(buf[:n]))

	// ...and a TCP SYN to the listed TCP port is accepted (rule counter counts it).
	listingBefore := nft(t, "list", "chain", "inet", table, "input")
	require.Equal(t, 0, acceptPackets(t, listingBefore, "dport 23456 "))
	tcpConn, err := net.DialTimeout("tcp4", "127.0.0.1:23456", time.Second)
	if tcpConn != nil {
		tcpConn.Close()
	}
	_ = err
	listingAfter := nft(t, "list", "chain", "inet", table, "input")
	require.Greater(t, acceptPackets(t, listingAfter, "dport 23456 "), 0, "listed TCP port accept rule counts SYN packets")

	// A port not in the include never reaches its local socket: policy drop discards it.
	closedConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23499})
	require.NoError(t, err)
	defer closedConn.Close()
	closedSender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 23499})
	require.NoError(t, err)
	defer closedSender.Close()
	_, err = closedSender.Write([]byte("must-drop"))
	require.NoError(t, err)
	require.NoError(t, closedConn.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	_, _, err = closedConn.ReadFromUDP(buf)
	require.Error(t, err, "non-listed port must be dropped by policy")
	if ne, ok := err.(net.Error); ok {
		require.True(t, ne.Timeout())
	}
}

func acceptPackets(t *testing.T, listing string, match string) int {
	t.Helper()
	for _, line := range strings.Split(listing, "\n") {
		if strings.Contains(line, match) && strings.Contains(line, "accept") {
			idx := strings.Index(line, "counter packets ")
			if idx < 0 {
				continue
			}
			var packets, bytes int
			_, err := fmt.Sscanf(line[idx:], "counter packets %d bytes %d", &packets, &bytes)
			if err == nil {
				return packets
			}
		}
	}
	return 0
}
