package dnsmasq

import (
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/probe"
	"github.com/stretchr/testify/require"
)

func TestCheckSuffixLineMatchesProbeAndWritesOnce(t *testing.T) {
	require.Equal(t, probe.Suffix, checkSuffix)
	system := &router{File: "config dnsmasq\n\tlist server '127.0.0.42'\n\toption noresolv '1'\n\toption cachesize '0'\n\toption dnsforwardmax '1000'\n\tlist prohod_server '8.8.8.8'\n\toption prohod_taken '1'\n"}
	changed, err := TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed, "UCI settings did not need changes")

	want := "server=/" + probe.Suffix + "/" + address + "\n"
	found := ""
	for name, content := range system.Files {
		if strings.HasSuffix(name, "/"+checkSuffixFile) {
			found = content
		}
	}
	require.Equal(t, want, found)
	require.Equal(t, 1, system.Applies, "dnsmasq applied once to pick up the new folder file")
	require.Empty(t, system.Scripts, "no UCI script is staged for the extra file")

	// second take-over finds the file already there: no write, no apply
	changed, err = TakeOver(system)
	require.NoError(t, err)
	require.False(t, changed)
	require.Zero(t, system.Applies)

	// Restore takes the check suffix file away with the rest of prohod's files
	_, err = Restore(system)
	require.NoError(t, err)
	for name := range system.Files {
		require.False(t, strings.HasSuffix(name, "/"+checkSuffixFile), "check suffix file is removed on Restore")
	}
}
