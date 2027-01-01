package plan

import (
	"encoding/json"
	"testing"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

func buildPlainServerConfig(t *testing.T, uciText string) (*model.Config, *Result) {
	t.Helper()
	parsed, err := uci.Parse([]byte("config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '1.1.1.1'\n" + uciText))
	require.NoError(t, err)
	cfg, err := model.Load(parsed)
	require.NoError(t, err)
	res, err := Build(cfg, Facts{
		LANAddress: "192.168.1.1",
		Devices:    map[string]string{"wan": "pppoe-wan"},
	}, Options{
		RuleSetDir: "/tmp/prohod-server-test-rulesets",
		DecodeLink: func(link string) ([]byte, []string, error) {
			return []byte(`{"type":"socks","server":"example.org","server_port":1080}`), nil, nil
		},
		NoExternalUI: true,
	})
	require.NoError(t, err)
	return cfg, res
}

func TestDisabledServerLeavesConfigAndFirewallUnchanged(t *testing.T) {
	_, base := buildPlainServerConfig(t, "")
	_, withDisabled := buildPlainServerConfig(t, `
config server 'draft'
	option protocol 'vless'
	option listen_port '443'
config server_client 'dc'
	option server 'draft'
`)
	require.Equal(t, base.Config, withDisabled.Config)
	require.Empty(t, withDisabled.Dataplane.ServerPorts)
	_, noPort := buildPlainServerConfig(t, "config server 'draft'\n")
	require.Equal(t, base.Config, noPort.Config)
}

func TestServerPlannerInboundsRoutesAndIntent(t *testing.T) {
	uuid := "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"
	body := `
config source 'up1'
	option type 'links'
	list link 'vless://` + uuid + `@up.example.org:443#Up'
config section 'r1'
	option enabled '1'
	option user_domain_list_type 'dynamic'
	list user_domains 'example.com'
config member 'm1'
	option section 'r1'
	option source 'up1'
config server 'v1'
	option enabled '1'
	option protocol 'vless'
	option security 'reality'
	option listen_port '443'
	option public_address 'vpn.example.com'
	option open_firewall '1'
	list listen_interfaces 'wan'
	option routing_mode 'rules'
	option routing_section 'r1'
config server_client 'c_direct'
	option server 'v1'
	option name 'alice'
	option uuid '` + uuid + `'
	option routing_mode 'direct'
config server_client 'c_section'
	option server 'v1'
	option name 'bob'
	option uuid '7f2b0b3e-4c63-4d2f-8b66-1c5d4e3f2a10'
	option routing_mode 'section'
	option routing_section 'r1'
config server_client 'c_disabled'
	option server 'v1'
	option enabled '0'
	option name 'offuser'
	option uuid '8a3c1c4f-5d74-4e3a-9c77-2d6e5f4a3b21'
config server 'hy2'
	option enabled '1'
	option protocol 'hysteria2'
	option listen_port '4443'
	option open_firewall '1'
config server_client 'hc'
	option server 'hy2'
	option password 'hypass'
config server 'closedfw'
	option enabled '1'
	option protocol 'trojan'
	option listen_port '4444'
	option open_firewall '0'
config server_client 'cc'
	option server 'closedfw'
	option password 'tcpass'
`
	_, res := buildPlainServerConfig(t, body)

	var doc struct {
		Inbounds []map[string]any `json:"inbounds"`
		Route    struct {
			DefaultMark any              `json:"default_mark"`
			Final       string           `json:"final"`
			Rules       []map[string]any `json:"rules"`
		} `json:"route"`
	}
	require.NoError(t, json.Unmarshal(res.Config, &doc))

	byTag := make(map[string]map[string]any)
	for _, in := range doc.Inbounds {
		if tag, ok := in["tag"].(string); ok {
			byTag[tag] = in
		}
	}
	vIn := byTag["prohod-srv-v1"]
	require.NotNil(t, vIn)
	require.Equal(t, "vless", vIn["type"])
	require.Equal(t, "0.0.0.0", vIn["listen"])
	tls := vIn["tls"].(map[string]any)
	require.Equal(t, true, tls["enabled"])
	reality := tls["reality"].(map[string]any)
	require.Equal(t, true, reality["enabled"])
	require.NotNil(t, reality["handshake"])
	require.NotNil(t, byTag["prohod-srv-hy2"])
	require.NotNil(t, byTag["prohod-srv-closedfw"])

	users := vIn["users"].([]any)
	require.Len(t, users, 2, "disabled client is not emitted in users")
	for _, u := range users {
		require.NotEqual(t, "offuser", u.(map[string]any)["name"])
	}
	require.Equal(t, float64(dataplane.OutboundMark), doc.Route.DefaultMark)
	require.Equal(t, "direct-out", doc.Route.Final)

	// General LAN section rules keep proxyInbounds and never gain server tags in lists.
	generalRuleSeen := false
	sniffSeen := false
	for _, r := range doc.Route.Rules {
		list, isList := r["inbound"].([]any)
		if isList {
			hasServer, hasTProxy := false, false
			for _, item := range list {
				if item == "prohod-srv-v1" {
					hasServer = true
				}
				if item == tagTProxyInbound {
					hasTProxy = true
				}
			}
			if hasServer {
				require.Equal(t, "sniff", r["action"])
				sniffSeen = true
			}
			if hasTProxy && r["action"] != "sniff" {
				require.False(t, hasServer, "server tags must not be added to general LAN rules")
			}
		}
		if str, ok := r["inbound"].(string); ok && str == tagTProxyInbound {
			generalRuleSeen = true
			require.NotContains(t, r, "auth_user")
		}
	}
	require.True(t, sniffSeen)
	require.True(t, generalRuleSeen)

	// Exact string inbound == server tag selects only that server's route rules.
	serverRuleIndices := func(tag string) []int {
		var out []int
		for idx, r := range doc.Route.Rules {
			if r["inbound"] == tag {
				out = append(out, idx)
			}
		}
		return out
	}
	vRules := serverRuleIndices("prohod-srv-v1")
	require.GreaterOrEqual(t, len(vRules), 4) // alice override, bob override, rule_set clone, catch-all

	// Per-client overrides match auth_user and come before server list rules and fallback.
	require.Equal(t, "alice", doc.Route.Rules[vRules[0]]["auth_user"])
	require.Equal(t, "direct-out", doc.Route.Rules[vRules[0]]["outbound"])
	require.Equal(t, "bob", doc.Route.Rules[vRules[1]]["auth_user"])
	require.NotEqual(t, "direct-out", doc.Route.Rules[vRules[1]]["outbound"])

	var sawClone bool
	lastIdx := vRules[len(vRules)-1]
	for _, idx := range vRules[2:] {
		r := doc.Route.Rules[idx]
		if _, hasRS := r["rule_set"]; hasRS {
			sawClone = true
			require.NotContains(t, r, "source_ip_cidr")
		}
	}
	require.True(t, sawClone)
	lastRule := doc.Route.Rules[lastIdx]
	require.NotContains(t, lastRule, "auth_user")
	require.NotContains(t, lastRule, "rule_set")
	require.Equal(t, planTestSelectorTag("r1"), lastRule["outbound"])

	// Firewall intent: v1 TCP on resolved interface, hy2 UDP, closedfw excluded.
	require.Len(t, res.Dataplane.ServerPorts, 2)
	groups := res.Dataplane.ServerPorts
	require.Equal(t, []uint16{443}, groups[0].TCPPorts)
	require.Empty(t, groups[0].UDPPorts)
	require.Equal(t, []string{"pppoe-wan"}, groups[0].Interfaces)
	require.Empty(t, groups[1].TCPPorts)
	require.Equal(t, []uint16{4443}, groups[1].UDPPorts)
}

func planTestSelectorTag(section string) string {
	return RuleOutbound(&model.Config{Sections: []model.Section{{Name: section}}}, section)
}
