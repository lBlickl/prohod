//go:build linux && prohod_servers && with_quic && with_utls && with_trusttunnel && with_mieru

package plan_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/engine"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/plan"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

// TestServerProtocolsEngineCheck builds one Prohod configuration with every supported
// VPN server protocol, security and routing mode and has the real in-process sing-box
// build and check it (engine.Check), as the supervisor does before a start.
func TestServerProtocolsEngineCheck(t *testing.T) {
	const uciText = `config settings 'settings'
	option config_version '2'
	option dns_type 'udp'
	option dns_server '1.1.1.1'
	option disable_quic '1'

config source 'up1'
	option type 'links'
	list link 'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@up.example.org:443#Up'

config section 'rule1'
	option enabled '1'
	option user_domain_list_type 'dynamic'
	list user_domains 'example.com'
config member 'm1'
	option section 'rule1'
	option source 'up1'

config section 'onlydev'
	option enabled '1'
	option only_devices '192.168.1.50'
	option user_domain_list_type 'dynamic'
	list user_domains 'device-only.example'
config member 'm2'
	option section 'onlydev'
	option source 'up1'

config server 'vless_reality'
	option enabled '1'
	option protocol 'vless'
	option security 'reality'
	option listen_port '32001'
	option public_address 'vpn.example.com'
	option flow 'xtls-rprx-vision'
	option routing_mode 'rules'
	option routing_section 'rule1'
	list listen_interfaces 'wan'
config server_client 'c1'
	option server 'vless_reality'
	option name 'alice'
	option routing_mode 'direct'
config server_client 'c2'
	option server 'vless_reality'
	option name 'bob'
	option routing_mode 'section'
	option routing_section 'rule1'
config server_client 'c3_disabled'
	option server 'vless_reality'
	option enabled '0'
	option name 'disabled_user'

config server 'vless_tls'
	option enabled '1'
	option protocol 'vless'
	option security 'tls'
	option listen_port '32002'
	option routing_mode 'direct'
config server_client 'c4'
	option server 'vless_tls'

config server 'vless_tls_flow'
	option enabled '1'
	option protocol 'vless'
	option security 'tls'
	option listen_port '32003'
	option flow 'xtls-rprx-vision'
	option routing_mode 'rules'
config server_client 'c5'
	option server 'vless_tls_flow'

config server 'vless_enc_native'
	option enabled '1'
	option protocol 'vless'
	option security 'none'
	option vless_encryption 'native'
	option flow 'xtls-rprx-vision'
	option listen_port '32004'
config server_client 'c6'
	option server 'vless_enc_native'

config server 'vless_enc_xorpub'
	option enabled '1'
	option protocol 'vless'
	option security 'tls'
	option vless_encryption 'xorpub'
	option listen_port '32005'
config server_client 'c7'
	option server 'vless_enc_xorpub'

config server 'vless_enc_random'
	option enabled '1'
	option protocol 'vless'
	option security 'reality'
	option vless_encryption 'random'
	option listen_port '32006'
config server_client 'c8'
	option server 'vless_enc_random'

config server 'trojan_tls'
	option enabled '1'
	option protocol 'trojan'
	option security 'tls'
	option listen_port '32007'
config server_client 'c9'
	option server 'trojan_tls'

config server 'trojan_reality'
	option enabled '1'
	option protocol 'trojan'
	option security 'reality'
	option listen_port '32008'
config server_client 'c10'
	option server 'trojan_reality'

config server 'trojan_none'
	option enabled '1'
	option protocol 'trojan'
	option security 'none'
	option listen_port '32009'
config server_client 'c11'
	option server 'trojan_none'

config server 'ss1'
	option enabled '1'
	option protocol 'shadowsocks'
	option method 'aes-128-gcm'
	option listen_port '32010'
config server_client 'c12'
	option server 'ss1'

config server 'ss2'
	option enabled '1'
	option protocol 'shadowsocks'
	option method 'aes-256-gcm'
	option listen_port '32011'
config server_client 'c13'
	option server 'ss2'

config server 'ss3'
	option enabled '1'
	option protocol 'shadowsocks'
	option method 'chacha20-ietf-poly1305'
	option listen_port '32012'
config server_client 'c14'
	option server 'ss3'

config server 'hy2'
	option enabled '1'
	option protocol 'hysteria2'
	option listen_port '32013'
	option routing_mode 'direct'
config server_client 'c15'
	option server 'hy2'

config server 'tuic'
	option enabled '1'
	option protocol 'tuic'
	option listen_port '32014'
config server_client 'c16'
	option server 'tuic'

config server 'vmess_none'
	option enabled '1'
	option protocol 'vmess'
	option security 'none'
	option listen_port '32015'
config server_client 'c17'
	option server 'vmess_none'

config server 'vmess_tls'
	option enabled '1'
	option protocol 'vmess'
	option security 'tls'
	option listen_port '32016'
config server_client 'c18'
	option server 'vmess_tls'

config server 'anytls'
	option enabled '1'
	option protocol 'anytls'
	option listen_port '32017'
config server_client 'c19'
	option server 'anytls'

config server 'mixed_auth'
	option enabled '1'
	option protocol 'mixed'
	option listen_port '32018'
config server_client 'c20'
	option server 'mixed_auth'

config server 'mixed_open'
	option enabled '1'
	option protocol 'mixed'
	option listen_port '32019'
	option allow_anonymous '1'

config server 'http_auth'
	option enabled '1'
	option protocol 'http'
	option listen_port '32020'
config server_client 'c21'
	option server 'http_auth'

config server 'http_open'
	option enabled '1'
	option protocol 'http'
	option listen_port '32021'
	option allow_anonymous '1'

config server 'socks_auth'
	option enabled '1'
	option protocol 'socks'
	option listen_port '32022'
config server_client 'c22'
	option server 'socks_auth'

config server 'tt_tcp'
	option enabled '1'
	option protocol 'trusttunnel'
	option network 'tcp'
	option listen_port '32023'
config server_client 'c23'
	option server 'tt_tcp'

config server 'tt_udp'
	option enabled '1'
	option protocol 'trusttunnel'
	option network 'udp'
	option listen_port '32024'
config server_client 'c24'
	option server 'tt_udp'

config server 'tt_both'
	option enabled '1'
	option protocol 'trusttunnel'
	option network 'tcp_udp'
	option listen_port '32025'
config server_client 'c25'
	option server 'tt_both'

config server 'mieru_tcp'
	option enabled '1'
	option protocol 'mieru'
	option transport 'TCP'
	option mtu '1400'
	option listen_port '32026'
config server_client 'c26'
	option server 'mieru_tcp'

config server 'mieru_udp'
	option enabled '1'
	option protocol 'mieru'
	option transport 'UDP'
	option listen_port '32027'
	option open_firewall '0'
config server_client 'c27'
	option server 'mieru_udp'

config server 'disabled_draft'
	option enabled '0'
	option protocol 'vless'
`

	root := t.TempDir()
	configFile := filepath.Join(root, "prohod")
	certDir := filepath.Join(root, "certs")
	require.NoError(t, os.WriteFile(configFile, []byte(uciText), 0o600))
	_, err := model.EnsureServerSecrets(configFile, certDir)
	require.NoError(t, err)
	parsed, err := uci.ReadFile(configFile)
	require.NoError(t, err)
	cfg, err := model.Load(parsed)
	require.NoError(t, err)
	for i := range cfg.Servers {
		cfg.Servers[i].CertDir = certDir
	}

	ruleSetDir := filepath.Join(root, "rulesets")
	built, err := plan.Build(cfg, plan.Facts{LANAddress: "192.168.1.1"}, plan.Options{
		RuleSetDir: ruleSetDir,
		DecodeLink: engine.DecodeLink,
		CheckOutbound: func(raw []byte) error {
			_, err := engine.CheckOutbound(raw, false)
			return err
		},
		NoExternalUI: true,
	})
	require.NoError(t, err)
	for _, name := range built.FileOrder {
		content, ok := built.Files[name]
		require.True(t, ok)
		require.NoError(t, os.MkdirAll(filepath.Dir(name), 0o755))
		require.NoError(t, os.WriteFile(name, content, 0o644))
	}

	notes, err := engine.Check(built.Config)
	for _, note := range notes {
		t.Logf("engine note: %s", note)
	}
	require.NoError(t, err, "sing-box refused a planner configuration with all server protocols")

	// Loop prevention and firewall aggregation: mieru_udp has open_firewall 0, hy2/tuic/tt_udp
	// contribute UDP only, shadowsocks contributes both TCP and UDP.
	require.Contains(t, string(built.Config), `"default_mark": `+strconv.Itoa(int(dataplane.OutboundMark)))
	var tcpPorts, udpPorts []uint16
	for _, group := range built.Dataplane.ServerPorts {
		tcpPorts = append(tcpPorts, group.TCPPorts...)
		udpPorts = append(udpPorts, group.UDPPorts...)
	}
	require.NotContains(t, tcpPorts, uint16(32027), "open_firewall 0 port must not be opened for TCP")
	require.NotContains(t, udpPorts, uint16(32027), "open_firewall 0 port must not be opened for UDP")
	require.Contains(t, udpPorts, uint16(32013), "hysteria2 opens UDP")
	require.NotContains(t, tcpPorts, uint16(32013), "hysteria2 does not open TCP")
	require.Contains(t, tcpPorts, uint16(32010), "shadowsocks opens TCP")
	require.Contains(t, udpPorts, uint16(32010), "shadowsocks opens UDP")
	require.Contains(t, udpPorts, uint16(32024), "trusttunnel udp opens UDP")
	require.NotContains(t, tcpPorts, uint16(32024), "trusttunnel udp-only does not open TCP")
	require.Contains(t, tcpPorts, uint16(32025), "trusttunnel tcp_udp opens TCP")
	require.Contains(t, udpPorts, uint16(32025), "trusttunnel tcp_udp opens UDP")
}
