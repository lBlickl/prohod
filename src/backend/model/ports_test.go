package model

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

func TestNormalizePorts(t *testing.T) {
	t.Parallel()
	ranges, err := NormalizePorts([]string{"443", "443", "8000-9000", "9000-9010", "7000, 7005-7010", "7000-7006", "443-443"})
	require.NoError(t, err)
	require.Equal(t, []PortRange{{From: 443, To: 443}, {From: 7000, To: 7010}, {From: 8000, To: 9010}}, ranges)
	require.Equal(t, []string{"443", "7000-7010", "8000-9010"}, PortRangeTexts(ranges))
	require.Equal(t, "8000:9000", (PortRange{From: 8000, To: 9000}).ColonString())
	require.Equal(t, "443", (PortRange{From: 443, To: 443}).String())

	single, err := NormalizePorts([]string{"65535-65535"})
	require.NoError(t, err)
	require.Equal(t, []PortRange{{From: 65535, To: 65535}}, single)

	for _, empty := range [][]string{nil, {""}, {" ,  "}} {
		r, err := NormalizePorts(empty)
		require.NoError(t, err)
		require.Empty(t, r)
	}
	for _, bad := range []string{"0", "65536", "9000-8000", "abc", "-5", "80-", "1-2-3", "443.5", "65535-65536", "0-443", "443-0"} {
		_, err := NormalizePorts([]string{bad})
		require.Error(t, err, bad)
		require.Contains(t, err.Error(), bad)
	}
}

func loadWithExtra(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	parsed, err := uci.Parse([]byte(fmt.Sprintf("config settings 'settings'\n\toption config_version '%v'\n%s", FormatVersion, extra)))
	require.NoError(t, err)
	return Load(parsed)
}

func TestLoadSectionPortsAndValidation(t *testing.T) {
	t.Parallel()
	cfg, err := loadWithExtra(t, `
config section 'r'
	list ports '443'
	list ports '8000-9000 9001'
	list ports '443'
	list only_devices '192.168.1.5'

config source 's'
	option type 'subscription'
	option url 'https://sub.example.net/token'
`)
	require.NoError(t, err)
	s := cfg.Section("r")
	require.Equal(t, []string{"443", "8000-9001"}, s.Ports)
	require.False(t, s.HasEnabledLists())
	require.Empty(t, cfg.Source("s").FilterMode)
	require.Empty(t, cfg.Source("s").IncludeRegex)

	_, err = loadWithExtra(t, "config section 'r'\n\tlist ports '70000'\n")
	require.Error(t, err)
	require.Contains(t, err.Error(), "ports")
}

func TestLoadSourceFiltersAndOverrides(t *testing.T) {
	t.Parallel()
	cfg, err := loadWithExtra(t, `
config source 's'
	option type 'subscription'
	option url '/etc/prohod/my-sub.yaml'
	option filter_mode 'include'
	list include_regex '^NL'
	list exclude_regex 'ads'
	list exclude_protocols 'hysteria2'
	option override_prefix 'P:'
	option override_suffix ':S'
	list override_rename '^NL (.+) => EU $1'
	option override_patch '{"tls":{"insecure":true}}'
`)
	require.NoError(t, err)
	s := cfg.Source("s")
	require.Equal(t, "/etc/prohod/my-sub.yaml", s.URL)

	require.Equal(t, "include", s.FilterMode)
	require.Equal(t, []string{"^NL"}, s.IncludeRegex)
	require.Equal(t, []string{"ads"}, s.ExcludeRegex)
	require.Equal(t, []string{"hysteria2"}, s.ExcludeProtocols)
	require.Equal(t, "P:", s.OverridePrefix)
	require.Equal(t, ":S", s.OverrideSuffix)
	require.Equal(t, []string{`^NL (.+) => EU $1`}, s.OverrideRename)
	require.Equal(t, `{"tls":{"insecure":true}}`, s.OverridePatch)

	cases := []struct {
		extra string
		says  string
	}{
		{"\toption filter_mode 'some'", "filter_mode"},
		{"\tlist include_regex '['", "include_regex"},
		{"\tlist exclude_regex '(?='", "exclude_regex"},
		{"\toption override_prefix '" + strings.Repeat("a", 100) + "'\n\toption override_suffix '" + strings.Repeat("b", 100) + "'", "override_prefix"},
		{"\tlist override_rename 'missing-arrow'", "override_rename"},
		{"\tlist override_rename '[ => x'", "override_rename"},
		{"\toption override_patch '{\"type\":\"vless\"}'", "override_patch"},
		{"\toption override_patch '{\"detour\":\"x\"}'", "override_patch"},
		{"\toption override_patch '[1]'", "override_patch"},
		{"\toption url '/etc/shadow'", "local subscription"},
		{"\toption url '/etc/prohod/../shadow'", "local subscription"},
		{"\toption url '/etc/prohod'", "local subscription"},
	}
	for _, tc := range cases {
		extra := "\nconfig source 's'\n\toption type 'subscription'\n\toption url 'https://sub.example.net/x'\n" + tc.extra + "\n"
		if strings.Contains(tc.extra, "option url") {
			extra = "\nconfig source 's'\n\toption type 'subscription'\n" + tc.extra + "\n"
		}
		_, err := loadWithExtra(t, extra)
		require.Error(t, err, tc.extra)
		require.Contains(t, err.Error(), tc.says, tc.extra)
	}

	// many regexes past 16 is refused
	var many strings.Builder
	many.WriteString("\nconfig source 's'\n\toption type 'subscription'\n\toption url '/etc/subscriptions/list.yaml'\n")
	for i := 0; i < 17; i++ {
		fmt.Fprintf(&many, "\tlist include_regex 'p%d'\n", i)
	}
	_, err = loadWithExtra(t, many.String())
	require.Error(t, err)
}
