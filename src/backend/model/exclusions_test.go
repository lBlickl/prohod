package model

import (
	"testing"

	"github.com/prohod/prohod/src/backend/uci"

	"github.com/stretchr/testify/require"
)

func TestExclusionsLoad(t *testing.T) {
	t.Parallel()
	parsed, err := uci.Parse([]byte("config settings 'settings'\n\toption config_version '2'\n" +
		"\nconfig section 'main'\n\tlist excluded_domains 'example.com'\n\tlist excluded_domains '.sub.example.org'\n\toption excluded_domains_text 'text.example.com, other.example.org // comment'\n" +
		"\nconfig section 'bare'\n" +
		"\nconfig source 'own'\n\toption type 'links'\n\tlist link 'vless://u@a.example:443#A'\n\tlist exclude_servers 'USA AI-1'\n\tlist exclude_servers 'b.example:443'\n" +
		"\nconfig source 'plain'\n\toption type 'links'\n\tlist link 'vless://u@p.example:443#P'\n"))
	require.NoError(t, err)
	config, err := Load(parsed)
	require.NoError(t, err)
	require.Equal(t, []string{"example.com", ".sub.example.org"}, config.Section("main").ExcludedDomains)
	require.Equal(t, "text.example.com, other.example.org // comment", config.Section("main").ExcludedDomainsText)
	require.Nil(t, config.Section("bare").ExcludedDomains)
	require.Equal(t, "", config.Section("bare").ExcludedDomainsText)
	require.Equal(t, []string{"USA AI-1", "b.example:443"}, config.Source("own").ExcludeServers)
	require.Nil(t, config.Source("plain").ExcludeServers)
}

func TestExcludesServer(t *testing.T) {
	t.Parallel()
	const link = "vless://u@a.example:8443?security=tls#USA%20AI-1"
	cases := []struct {
		title string
		list  []string
		name  string
		host  string
		port  string
		link  string
		want  bool
	}{
		{title: "nil list", list: nil, name: "USA AI-1", want: false},
		{title: "empty list", list: []string{}, name: "USA AI-1", want: false},
		{title: "blank items", list: []string{"", "   "}, name: "USA AI-1", want: false},
		{title: "exact name", list: []string{"USA AI-1"}, name: "USA AI-1", want: true},
		{title: "name case and outer space", list: []string{"  usa ai-1 "}, name: "USA AI-1", want: true},
		{title: "name part is not enough", list: []string{"USA"}, name: "USA AI-1", want: false},
		{title: "name with other name is not matched", list: []string{"USA AI-2"}, name: "USA AI-1", want: false},
		{title: "link exact", list: []string{link}, name: "Other", host: "other.example", link: link, want: true},
		{title: "link trimmed", list: []string{" " + link + " "}, link: link, want: true},
		{title: "link part is not enough", list: []string{"vless://u@a.example"}, link: link, want: false},
		{title: "host exact", list: []string{"A.Example"}, host: "a.example", port: "8443", want: true},
		{title: "host on any port", list: []string{"a.example"}, host: "a.example", port: "443", want: true},
		{title: "host subdomain is another host", list: []string{"example"}, host: "a.example", want: false},
		{title: "host:port match", list: []string{"a.example:8443"}, host: "a.example", port: "8443", want: true},
		{title: "host:port other port", list: []string{"a.example:443"}, host: "a.example", port: "8443", want: false},
		{title: "ipv4:port match", list: []string{"192.0.2.10:51820"}, host: "192.0.2.10", port: "51820", want: true},
		{title: "ipv6 bracket host:port", list: []string{"[2001:db8::5]:443"}, host: "2001:db8::5", port: "443", want: true},
		{title: "ipv6 bare host:port", list: []string{"2001:db8::5:443"}, host: "2001:db8::5", port: "443", want: true},
		{title: "ipv6 bare address", list: []string{"2001:DB8::5"}, host: "2001:db8::5", port: "8443", want: true},
		{title: "ipv6 bracketed address", list: []string{"[2001:db8::5]"}, host: "2001:db8::5", port: "8443", want: true},
		{title: "ipv6 bracketed host in outbound", list: []string{"[2001:db8::5]:443"}, host: "[2001:db8::5]", port: "443", want: true},
		{title: "ipv6 other port", list: []string{"[2001:db8::5]:444"}, host: "2001:db8::5", port: "443", want: false},
		{title: "empty host no host match", list: []string{"a.example:443"}, host: "", port: "", want: false},
		{title: "empty name no name match", list: []string{"Server"}, name: "", host: "other.example", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.title, func(t *testing.T) {
			t.Parallel()
			s := &Source{ExcludeServers: tc.list}
			require.Equal(t, tc.want, s.ExcludesServer(tc.name, tc.host, tc.port, tc.link))
		})
	}
	require.True(t, (&Source{ExcludeServers: []string{"USA AI-1"}}).ExcludesServerName("usa ai-1"))
	require.False(t, (&Source{}).ExcludesServerName("USA AI-1"))
}
