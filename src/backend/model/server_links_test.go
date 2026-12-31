package model

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

func TestServerLinksEncodingAndRoundtrip(t *testing.T) {
	protocols := []struct {
		proto    string
		security string
		extra    string
	}{
		{"vless", "tls", ""},
		{"trojan", "tls", ""},
		{"trojan", "reality", ""},
		{"shadowsocks", "none", "\toption method 'aes-128-gcm'\n"},
		{"hysteria2", "tls", ""},
		{"tuic", "tls", ""},
		{"vmess", "tls", ""},
		{"anytls", "tls", ""},
		{"mixed", "none", ""},
		{"http", "none", ""},
		{"socks", "none", ""},
		{"trusttunnel", "tls", ""},
		{"mieru", "none", ""},
	}
	var body strings.Builder
	body.WriteString("config settings 'settings'\n\toption config_version '2'\n")
	for i, tc := range protocols {
		srv := "srv" + strconv.Itoa(i)
		body.WriteString("config server '" + srv + "'\n\toption protocol '" + tc.proto + "'\n\toption listen_port '" + strconv.Itoa(20000+i) + "'\n\toption public_address 'vpn.example.com'\n")
		if tc.security != "none" {
			body.WriteString("\toption security '" + tc.security + "'\n")
		} else if tc.proto == "vless" {
			body.WriteString("\toption security 'none'\n")
		}
		body.WriteString(tc.extra)
		body.WriteString("config server_client 'cl" + strconv.Itoa(i) + "'\n\toption server '" + srv + "'\n\toption name 'user" + strconv.Itoa(i) + "'\n")
	}
	parsed, err := uci.Parse([]byte(body.String()))
	require.NoError(t, err)
	// Fill credentials through the pure defaults pass (tests never touch uci.Edit).
	_, err = applyServerDefaults(parsed, &repeatReader{b: 0x5a})
	require.NoError(t, err)
	for _, sec := range parsed.SectionsOfType("server_client") {
		// Exercise special characters through password userinfo where protocol permits it.
		special := "p:@/?#%+x"
		switch sec.Get("server") {
		case "srv0", "srv3", "srv8", "srv9", "srv10":
			// leave generated password (or mixed/http/socks printable)
		default:
			sec.Set("password", special)
		}
	}
	cfg, err := Load(parsed)
	require.NoError(t, err)
	links := ServerLinks(cfg, map[string]string{"srv0": "2001:db8::10"})
	require.Len(t, links, len(protocols))
	for i, item := range links {
		require.Empty(t, item.Error, item.ServerName+": "+item.Error)
		require.NotEmpty(t, item.URL)
		require.True(t, json.Valid([]byte(item.OutboundJSON)), item.OutboundJSON)
		require.NotContains(t, item.URL, "@0.0.0.0:")
		var out map[string]any
		require.NoError(t, json.Unmarshal([]byte(item.OutboundJSON), &out))
		require.EqualValues(t, 20000+i, out["server_port"])
		if i == 0 {
			require.Equal(t, "2001:db8::10", out["server"])
			u, err := url.Parse(item.URL)
			require.NoError(t, err)
			require.Equal(t, "2001:db8::10", u.Hostname())
		}
		if item.Protocol == "vmess" {
			encoded := strings.TrimPrefix(item.URL, "vmess://")
			raw, err := base64.StdEncoding.DecodeString(encoded)
			require.NoError(t, err)
			var vm map[string]string
			require.NoError(t, json.Unmarshal(raw, &vm))
			require.Contains(t, vm["ps"], item.ServerLabel)
			require.Equal(t, strconv.Itoa(20000+i), vm["port"])
		} else {
			fragment := labelAfterHash(item.URL)
			require.Contains(t, fragment, item.ServerLabel)
		}

		switch item.Protocol {
		case "trojan":
			u, err := url.Parse(item.URL)
			require.NoError(t, err)
			require.Equal(t, "p:@/?#%+x", u.User.Username())
		case "hysteria2", "anytls":
			u, err := url.Parse(item.URL)
			require.NoError(t, err)
			require.Equal(t, "p:@/?#%+x", u.User.Username())
		case "tuic", "mieru":
			u, err := url.Parse(item.URL)
			require.NoError(t, err)
			pw, ok := u.User.Password()
			require.True(t, ok)
			require.Equal(t, "p:@/?#%+x", pw)
		case "shadowsocks":
			rest := strings.TrimPrefix(item.URL, "ss://")
			user, _, _ := strings.Cut(rest, "@")
			raw, err := base64.RawURLEncoding.DecodeString(user)
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(string(raw), "aes-128-gcm:"))
		}
	}
}

type repeatReader struct{ b byte }

func (r *repeatReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.b
	}
	return len(p), nil
}

func labelAfterHash(link string) string {
	_, frag, _ := strings.Cut(link, "#")
	v, err := url.PathUnescape(frag)
	if err != nil {
		return frag
	}
	return v
}

func TestServerLinksMissingPublicAddress(t *testing.T) {
	cfg, err := loadServerUCI(t, `
config server 's1'
	option protocol 'trojan'
	option enabled '1'
	option listen_port '443'
config server_client 'c1'
	option server 's1'
	option password 'secret'
`)
	require.NoError(t, err)
	links := ServerLinks(cfg, nil)
	require.Len(t, links, 1)
	require.NotEmpty(t, links[0].Error)
	require.Empty(t, links[0].URL)
}

func TestTTVarintBoundaries(t *testing.T) {
	cases := []struct {
		v      uint64
		length int
	}{
		{0, 1}, {63, 1}, {64, 2}, {16383, 2}, {16384, 4}, {(1 << 30) - 1, 4}, {1 << 30, 8},
	}
	for _, tc := range cases {
		got := ttWriteVarint(nil, tc.v)
		require.Len(t, got, tc.length)
	}
}
