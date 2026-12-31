package model

import (
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

const serverBaseUCI = "config settings 'settings'\n\toption config_version '2'\n"

func loadServerUCI(t *testing.T, body string) (*Config, error) {
	t.Helper()
	parsed, err := uci.Parse([]byte(serverBaseUCI + body))
	require.NoError(t, err)
	return Load(parsed)
}

func TestServerDraftDefaults(t *testing.T) {
	cfg, err := loadServerUCI(t, "config server 'draft1'\n")
	require.NoError(t, err)
	require.Len(t, cfg.Servers, 1)
	s := cfg.Servers[0]
	require.False(t, s.Enabled)
	require.Equal(t, "draft1", s.Label)
	require.Equal(t, "vless", s.Protocol)
	require.Equal(t, "0.0.0.0", s.Listen)
	require.True(t, s.OpenFirewall)
	require.Equal(t, ServerSecurityReality, s.Security)
	require.Equal(t, "www.microsoft.com", s.TLSServerName)
	require.Equal(t, "www.microsoft.com", s.RealityHandshakeServer)
	require.Equal(t, "443", s.RealityHandshakePort)
	require.Equal(t, "none", s.VLESSEncryption)
	require.Equal(t, ServerRoutingRules, s.RoutingMode)
	require.False(t, cfg.HasEnabledServers())
}

func TestServerValidationTable(t *testing.T) {
	validClient := "config server_client 'c1'\n\toption server 's1'\n"
	cases := []struct {
		name  string
		body  string
		errIn string
	}{
		{"enabled needs port", "config server 's1'\n\toption enabled '1'\n", "listen_port"},
		{"enabled needs client", "config server 's1'\n\toption enabled '1'\n\toption listen_port '443'\n", "enabled client"},
		{"reserved dns 53", "config server 's1'\n\toption enabled '1'\n\toption listen_port '53'\n" + validClient, "reserved"},
		{"reserved clash 9090", "config server 's1'\n\toption enabled '1'\n\toption listen_port '9090'\n" + validClient, "reserved"},
		{"reserved tproxy 1602", "config server 's1'\n\toption enabled '1'\n\toption listen_port '1602'\n" + validClient, "reserved"},
		{"reserved probe 1603", "config server 's1'\n\toption enabled '1'\n\toption listen_port '1603'\n" + validClient, "reserved"},
		{"mixed proxy port conflict", "config section 'r1'\n\toption mixed_proxy_port '4444'\nconfig server 's1'\n\toption enabled '1'\n\toption listen_port '4444'\n" + validClient, "mixed proxy"},
		{"two servers same port", "config server 's1'\n\toption enabled '1'\n\toption listen_port '8443'\nconfig server_client 'c1'\n\toption server 's1'\nconfig server 's2'\n\toption enabled '1'\n\toption listen_port '8443'\nconfig server_client 'c2'\n\toption server 's2'\n", "already used"},
		{"same port disabled ok", "config server 's1'\n\toption enabled '0'\n\toption listen_port '8443'\nconfig server 's2'\n\toption enabled '1'\n\toption listen_port '8443'\nconfig server_client 'c2'\n\toption server 's2'\n", ""},
		{"disabled bad port still rejected", "config server 's1'\n\toption listen_port 'abc'\n", "listen_port"},
		{"anonymous vless refused", "config server 's1'\n\toption protocol 'vless'\n\toption allow_anonymous '1'\n", "allow_anonymous"},
		{"anonymous mixed with enabled client refused", "config server 's1'\n\toption protocol 'mixed'\n\toption allow_anonymous '1'\n" + validClient, "allow_anonymous"},
		{"anonymous mixed without clients ok", "config server 's1'\n\toption protocol 'mixed'\n\toption allow_anonymous '1'\n", ""},
		{"bad protocol", "config server 's1'\n\toption protocol 'telnet'\n", "unknown protocol"},
		{"ss method allowlist", "config server 's1'\n\toption protocol 'shadowsocks'\n\toption method '2022-blake3-aes-128-gcm'\n", "method"},
		{"hy2 security none refused", "config server 's1'\n\toption protocol 'hysteria2'\n\toption security 'none'\n", "security"},
		{"anytls none refused", "config server 's1'\n\toption protocol 'anytls'\n\toption security 'none'\n", "security"},
		{"ss tls refused", "config server 's1'\n\toption protocol 'shadowsocks'\n\toption security 'tls'\n", "security"},
		{"vmess reality refused", "config server 's1'\n\toption protocol 'vmess'\n\toption security 'reality'\n", "security"},
		{"vision flow without tls or enc refused", "config server 's1'\n\toption security 'none'\n\toption flow 'xtls-rprx-vision'\n", "xtls-rprx-vision"},
		{"flow on non vless refused", "config server 's1'\n\toption protocol 'trojan'\n\toption flow 'xtls-rprx-vision'\n", "flow"},
		{"bad reality key", "config server 's1'\n\toption reality_private_key 'short'\n", "reality_private_key"},
		{"bad short id", "config server 's1'\n\toption reality_short_id 'xyz'\n", "reality_short_id"},
		{"bad iface", "config server 's1'\n\tlist listen_interfaces 'wan;bad'\n", "listen_interfaces"},
		{"long iface", "config server 's1'\n\tlist listen_interfaces 'thisnameiswaytoolong'\n", "listen_interfaces"},
		{"half cert path", "config server 's1'\n\toption security 'tls'\n\toption tls_certificate_path '/tmp/a.pem'\n", "together"},
		{"relative cert path", "config server 's1'\n\toption security 'tls'\n\toption tls_certificate_path 'cert.pem'\n\toption tls_key_path 'key.pem'\n", "absolute"},
		{"wildcard public address", "config server 's1'\n\toption public_address '0.0.0.0'\n", "public_address"},
		{"bad server section name", "config server 'bad-name'\n", "section name"},
		{"bad user name for mixed", "config server 's1'\n\toption protocol 'mixed'\n" + "config server_client 'c1'\n\toption server 's1'\n\toption name 'bad name'\n", "name"},
		{"bad uuid", "config server 's1'\n" + "config server_client 'c1'\n\toption server 's1'\n\toption uuid 'not-a-uuid'\n", "uuid"},
		{"duplicate enabled logins", "config server 's1'\n\toption protocol 'trojan'\nconfig server_client 'c1'\n\toption server 's1'\n\toption name 'same'\nconfig server_client 'c2'\n\toption server 's1'\n\toption name 'same'\n", "unique"},
		{"bad client routing mode", "config server 's1'\n" + "config server_client 'c1'\n\toption server 's1'\n\toption routing_mode 'block'\n", "routing_mode"},
		{"routing section missing", "config server 's1'\n\toption routing_mode 'section'\n\toption routing_section 'nope'\n", "does not exist"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadServerUCI(t, tc.body)
			if tc.errIn == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tc.errIn)
			}
		})
	}
}

func TestServerTagsLabelsAndOrphans(t *testing.T) {
	body := `
config server 'srv_a'
	option label 'Same label'
config server 'srv_b'
	option label 'Same label'
config server_client 'orphan1'
	option server 'deleted_server'
	option name 'orphan'
`
	cfg, err := loadServerUCI(t, body)
	require.NoError(t, err)
	require.Len(t, cfg.Servers, 2)
	require.Equal(t, "prohod-srv-srv_a", ServerInboundTag(cfg.Servers[0].Name))
	require.Equal(t, "prohod-srv-srv_b", ServerInboundTag(cfg.Servers[1].Name))
	require.NotEqual(t, ServerInboundTag(cfg.Servers[0].Name), ServerInboundTag(cfg.Servers[1].Name))
	require.Len(t, cfg.OrphanServerClients, 1)
	require.Equal(t, "orphan1", cfg.OrphanServerClients[0].SectionName)
	require.Empty(t, cfg.Servers[0].Clients)
}

func TestServerRoutingSectionAndFirewallMatrix(t *testing.T) {
	body := `
config source 'up1'
	option type 'links'
	list link 'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@example.org:443#Up'
config section 'rule1'
	option enabled '1'
	option user_domain_list_type 'dynamic'
	list user_domains 'example.org'
config member 'm1'
	option section 'rule1'
	option source 'up1'
config server 's1'
	option enabled '1'
	option listen_port '443'
	option routing_mode 'section'
	option routing_section 'rule1'
config server_client 'c1'
	option server 's1'
	option uuid '6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11'
`
	cfg, err := loadServerUCI(t, body)
	require.NoError(t, err)
	require.True(t, cfg.HasEnabledServers())
	require.True(t, cfg.Servers[0].Clients[0].Enabled)
	require.Equal(t, "c1", cfg.Servers[0].Clients[0].Username)

	// direct-only rule has no selector: routing_mode section rejects it
	directTarget := strings.Replace(body, "option routing_section 'rule1'", "option routing_section 'd1'", 1) +
		"\nconfig section 'd1'\n\toption enabled '1'\nconfig member 'md'\n\toption section 'd1'\n\toption source 'direct'\n"
	_, err = loadServerUCI(t, directTarget)
	require.ErrorContains(t, err, "selector")

	matrix := []struct {
		protocol  string
		network   string
		transport string
		tcp, udp  bool
	}{
		{"vless", "", "", true, false},
		{"trojan", "", "", true, false},
		{"vmess", "", "", true, false},
		{"anytls", "", "", true, false},
		{"mixed", "", "", true, false},
		{"http", "", "", true, false},
		{"socks", "", "", true, false},
		{"shadowsocks", "", "", true, true},
		{"hysteria2", "", "", false, true},
		{"tuic", "", "", false, true},
		{"trusttunnel", "tcp", "", true, false},
		{"trusttunnel", "udp", "", false, true},
		{"trusttunnel", "tcp_udp", "", true, true},
		{"mieru", "", "TCP", true, false},
		{"mieru", "", "UDP", false, true},
	}
	for _, tc := range matrix {
		s := Server{Protocol: tc.protocol, Network: tc.network, Transport: tc.transport}
		tcp, udp := s.FirewallPorts()
		require.Equal(t, tc.tcp, tcp, tc.protocol+" "+tc.network+" "+tc.transport)
		require.Equal(t, tc.udp, udp, tc.protocol+" "+tc.network+" "+tc.transport)
	}
}
