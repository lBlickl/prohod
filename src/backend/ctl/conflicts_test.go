package ctl

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/prohod/prohod/src/backend/sockets"
	"github.com/stretchr/testify/require"
)

func listenerOf(protocol, addr string, port uint16, pid int, program string) sockets.Listener {
	return sockets.Listener{Protocol: protocol, Address: netip.AddrPortFrom(netip.MustParseAddr(addr), port), PID: pid, Program: program}
}

func TestEvaluatePortConflicts(t *testing.T) {
	listeners := []sockets.Listener{
		// Our own svoboda listeners are not conflicts when we already run.
		listenerOf("udp", "0.0.0.0", 1602, 100, "svoboda"),
		// Tachyon wildcard sockets take tproxy, dead end and DNS.
		listenerOf("tcp", "0.0.0.0", 1602, 24085, "tachyon-core"),
		listenerOf("tcp", "0.0.0.0", 1603, 24085, "tachyon-core"),
		listenerOf("udp", "127.0.0.42", 53, 24085, "tachyon-core"),
		// dnsmasq on the LAN address only does not block 127.0.0.42.
		listenerOf("tcp", "192.168.1.1", 53, 25407, "dnsmasq"),
		listenerOf("udp", "192.168.1.1", 53, 25407, "dnsmasq"),
	}
	nft := []string{"table inet fw4", "table inet TachyonTable", "table inet ProhodTable", "table ip nat"}
	report := evaluatePortConflicts(listeners, nft, true, true, 100)
	require.False(t, report.Clear)
	require.True(t, report.TachyonPresent)
	require.True(t, report.TachyonAutostart)
	require.Equal(t, []string{"TachyonTable"}, report.Tables)

	seenEndpoint := map[string]int{}
	for _, pc := range report.Ports {
		require.NotEqual(t, "svoboda", pc.Program)
		require.NotEqual(t, "dnsmasq", pc.Program)
		seenEndpoint[pc.Protocol+" "+pc.Endpoint]++
		require.Contains(t, pc.Holder, "tachyon-core")
	}
	require.Equal(t, 1, seenEndpoint["tcp 0.0.0.0:1602"])
	require.Equal(t, 1, seenEndpoint["tcp 127.0.0.1:1603"])
	require.Equal(t, 1, seenEndpoint["udp 127.0.0.42:53"])
	require.NotContains(t, seenEndpoint, "tcp 127.0.0.42:53")

	// clean router: no foreign holder on our endpoints, no competitor tables
	clean := evaluatePortConflicts([]sockets.Listener{
		listenerOf("tcp", "192.168.1.1", 53, 25407, "dnsmasq"),
	}, []string{"table inet fw4", "table inet ProhodTable"}, false, false, 1)
	require.True(t, clean.Clear)
	require.False(t, clean.TachyonPresent)
	require.Empty(t, clean.Ports)
	require.Empty(t, clean.Tables)
}

func TestReadSwitchStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	idle, err := readSwitchStatus(path, 1000)
	require.NoError(t, err)
	require.False(t, idle.Active)
	require.Equal(t, "idle", idle.Result)
	require.Zero(t, idle.LeftS)

	require.NoError(t, os.WriteFile(path, []byte(`{"active":true,"confirmed":false,"started_at":1000,"expires_at":1100,"result":"pending"}`), 0o600))
	active, err := readSwitchStatus(path, 1030)
	require.NoError(t, err)
	require.True(t, active.Active)
	require.EqualValues(t, 70, active.LeftS)

	expired, err := readSwitchStatus(path, 1200)
	require.NoError(t, err)
	require.Zero(t, expired.LeftS)

	require.NoError(t, os.WriteFile(path, []byte(`{broken`), 0o600))
	_, err = readSwitchStatus(path, 1000)
	require.Error(t, err)
}
