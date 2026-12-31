//go:build with_quic && with_utls && with_clash_api

package plan_test

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/engine"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/notice"
	"github.com/prohod/prohod/src/backend/plan"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

func planTestKey(fill byte) string {
	raw := make([]byte, 32)
	for index := range raw {
		raw[index] = fill
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func quoteUCIValue(text string) string {
	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

func plainWGConfText() string {
	return "[Interface]\n" +
		"PrivateKey = " + planTestKey(11) + "\n" +
		"Address = 10.20.0.2, 2001:db8:20::2/128\n" +
		"DNS = 1.1.1.1\n" +
		"\n[Peer]\n" +
		"PublicKey = " + planTestKey(12) + "\n" +
		"Endpoint = 192.0.2.10:51820\n" +
		"AllowedIPs = 0.0.0.0/0, ::/0\n" +
		"PersistentKeepalive = 21\n" +
		"Reserved = 3, 1, 4\n"
}

func amneziaWGConfText() string {
	return "# AWG profile\r\n[Interface]\r\n" +
		"PrivateKey = " + planTestKey(21) + "\r\n" +
		"Address = 10.30.0.2/32\r\nMTU = 1360\r\n" +
		"Jc = 5\r\nJmin = 50\r\nJmax = 100\r\nS1 = 20\r\nS2 = 21\r\nS3 = 22\r\nS4 = 23\r\n" +
		"H1 = 100-200\r\nH2 = 300\r\nI1 = <c 010203>\r\n" +
		"\r\n[Peer]\r\nPublicKey = " + planTestKey(22) + "\r\n" +
		"Endpoint = wg-endpoint.example.net:51821\r\nAllowedIPs = 0.0.0.0/0\r\nPersistentKeepalive = 15-25\r\n"
}

type tunnelDoc struct {
	Endpoints []map[string]any `json:"endpoints"`
	Outbounds []map[string]any `json:"outbounds"`
	Route     struct {
		Rules []map[string]any `json:"rules"`
	} `json:"route"`
}

func readTunnelDoc(t *testing.T, raw []byte) tunnelDoc {
	t.Helper()
	var doc tunnelDoc
	require.NoError(t, json.Unmarshal(raw, &doc))
	return doc
}

func tunnelEndpointsByTag(t *testing.T, doc tunnelDoc) map[string]map[string]any {
	t.Helper()
	byTag := map[string]map[string]any{}
	for _, endpoint := range doc.Endpoints {
		tag, ok := endpoint["tag"].(string)
		require.True(t, ok)
		_, twice := byTag[tag]
		require.False(t, twice, "duplicate endpoint tag %s", tag)
		byTag[tag] = endpoint
	}
	return byTag
}

func endpointMapOf(t *testing.T, doc tunnelDoc, tag string) map[string]any {
	t.Helper()
	endpoint := tunnelEndpointsByTag(t, doc)[tag]
	require.NotNil(t, endpoint, "endpoint %q is present in %v", tag, doc.Endpoints)
	return endpoint
}

func tunnelOutboundByTag(doc tunnelDoc, tag string) map[string]any {
	for _, outbound := range doc.Outbounds {
		if outbound["tag"] == tag {
			return outbound
		}
	}
	return nil
}

func tunnelStringsOf(item map[string]any, key string) []string {
	var result []string
	items, _ := item[key].([]any)
	for _, entry := range items {
		if text, ok := entry.(string); ok {
			result = append(result, text)
		}
	}
	return result
}

func modelConfigOf(t *testing.T, uciText string) *model.Config {
	t.Helper()
	parsed, err := uci.Parse([]byte(uciText))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	return config
}

const tunnelTestHead = "config settings 'settings'\n\toption config_version '2'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n"

func buildTunnelRules(t *testing.T, body string) (*plan.Result, error) {
	t.Helper()
	parsed, err := uci.Parse([]byte(tunnelTestHead + body))
	if err != nil {
		return nil, err
	}
	config, err := model.Load(parsed)
	if err != nil {
		return nil, err
	}
	return plan.Build(config, plan.Facts{}, plan.Options{DecodeLink: engine.DecodeLink})
}

func buildTunnelUCI(t *testing.T, body string) (*plan.Result, string) {
	t.Helper()
	result, err := buildTunnelRules(t, body)
	require.NoError(t, err)
	return result, tunnelTestHead + body
}

func checkTunnelWithEngine(t *testing.T, uciText string) {
	t.Helper()
	c := &goldenCase{files: map[string][]byte{
		inSettings: []byte(uciText),
		inFacts:    []byte("{}"),
	}}
	checked, refusal := checkWithEngine(t, c)
	require.True(t, checked, "sing-box build must be present in test tags")
	require.NoError(t, refusal, "real sing-box refused the generated tunnel configuration")
}

func allEndpointAndOutboundTags(doc tunnelDoc) map[string]bool {
	tags := map[string]bool{}
	for _, item := range append(append([]map[string]any{}, doc.Outbounds...), doc.Endpoints...) {
		if tag, ok := item["tag"].(string); ok {
			tags[tag] = true
		}
	}
	return tags
}

func TestPlanTunnelEndpointsSelectorsAndCascade(t *testing.T) {
	body := "\nconfig source 'awg'\n\toption type 'tunnel'\n\toption label 'Amnezia Home'\n\toption tunnel_conf " + quoteUCIValue(amneziaWGConfText()) + "\n\toption tunnel_detour 'wg'\n" +
		"\nconfig source 'wg'\n\toption type 'tunnel'\n\toption label 'WG Home'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig source 'proxy'\n\toption type 'links'\n\toption label 'Proxy'\n\tlist link 'socks5://127.0.0.1:1080'\n" +
		// rule main does NOT name awg or wg via detour-only; members take both plus proxy
		"\nconfig section 'main'\n\toption label 'Main'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.com'\n" +
		"\nconfig member\n\toption section 'main'\n\toption source 'awg'\n" +
		"\nconfig member\n\toption section 'main'\n\toption source 'wg'\n" +
		"\nconfig member\n\toption section 'main'\n\toption source 'proxy'\n" +
		// a cascade of a proxy row through a tunnel source
		"\nconfig section 'cascade'\n\toption label 'Cascade'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'cascade.example'\n" +
		"\nconfig member\n\toption section 'cascade'\n\toption source 'proxy'\n\toption via 'wg'\n" +
		// a row of a tunnel source with via to another source: a copy endpoint with detour
		"\nconfig section 'tunvia'\n\toption label 'TunVia'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'tunvia.example'\n" +
		"\nconfig member\n\toption section 'tunvia'\n\toption source 'wg'\n\toption via 'proxy'\n"

	result, uciText := buildTunnelUCI(t, body)
	doc := readTunnelDoc(t, result.Config)
	endpoints := tunnelEndpointsByTag(t, doc)
	require.NotEmpty(t, endpoints)

	// Base endpoints come first in UCI source order, then copies in sorted tag order.
	require.Equal(t, "Amnezia Home", doc.Endpoints[0]["tag"])
	require.Equal(t, "WG Home", doc.Endpoints[1]["tag"])

	awg := endpointMapOf(t, doc, "Amnezia Home")
	require.Equal(t, "amneziawg", awg["type"])
	require.Equal(t, false, awg["system"])
	require.Equal(t, float64(1360), awg["mtu"])
	require.Equal(t, float64(dataplane.OutboundMark), awg["routing_mark"], "endpoint sockets carry the bypass mark")
	require.NotEqual(t, float64(dataplane.ProxyMark), awg["routing_mark"])
	require.NotEqual(t, float64(dataplane.RouterMark), awg["routing_mark"])
	require.Equal(t, "dns-server", awg["domain_resolver"])
	amnezia, isMap := awg["amnezia"].(map[string]any)
	require.True(t, isMap)
	require.Equal(t, float64(5), amnezia["jc"])
	require.Equal(t, "100-200", amnezia["h1"])
	require.Equal(t, "WG Home", awg["detour"], "tunnel_detour resolves to the target tunnel endpoint tag")

	wg := endpointMapOf(t, doc, "WG Home")
	require.Equal(t, "wireguard", wg["type"])
	require.NotContains(t, wg, "amnezia")
	require.NotContains(t, wg, "mtu")
	require.NotContains(t, wg, "dns")
	require.NotContains(t, wg, "detour")
	require.Equal(t, float64(dataplane.OutboundMark), wg["routing_mark"])
	require.Equal(t, []any{"10.20.0.2/32", "2001:db8:20::2/128"}, wg["address"])

	tags := allEndpointAndOutboundTags(doc)
	for _, endpoint := range doc.Endpoints {
		if detour, ok := endpoint["detour"].(string); ok && detour != "" {
			require.True(t, tags[detour], "endpoint %v detours to missing tag %s", endpoint["tag"], detour)
		}
		require.False(t, result.Swappable[endpoint["tag"].(string)], "endpoints themselves are not hot-swappable")
	}

	for _, outbound := range doc.Outbounds {
		require.NotEqual(t, "tunnel", outbound["type"])
		require.NotEqual(t, "wireguard", outbound["type"])
		require.NotEqual(t, "amneziawg", outbound["type"])
		require.NotEqual(t, "Amnezia Home", outbound["tag"])
		require.NotEqual(t, "WG Home", outbound["tag"])
	}

	config := modelConfigOf(t, uciText)
	selectorTag := plan.RuleOutbound(config, "main")
	selector := tunnelOutboundByTag(doc, selectorTag)
	require.NotNil(t, selector)
	selectorMembers := tunnelStringsOf(selector, "outbounds")
	require.Contains(t, selectorMembers, "Amnezia Home")
	require.Contains(t, selectorMembers, "WG Home")
	var urltest map[string]any
	for _, member := range selectorMembers {
		if candidate := tunnelOutboundByTag(doc, member); candidate != nil && candidate["type"] == "urltest" {
			urltest = candidate
		}
	}
	require.NotNil(t, urltest, "rule with several servers has a URL test")
	require.Contains(t, tunnelStringsOf(urltest, "outbounds"), "Amnezia Home")
	require.Contains(t, tunnelStringsOf(urltest, "outbounds"), "WG Home")
	routedToSelector := false
	for _, rule := range doc.Route.Rules {
		if rule["outbound"] == selectorTag {
			routedToSelector = true
		}
	}
	require.True(t, routedToSelector, "route rules target the rule selector")

	cascadeOut := tunnelOutboundByTag(doc, "Proxy via WG Home")
	require.NotNil(t, cascadeOut, "proxy row via tunnel has a detoured outbound")
	require.Equal(t, "WG Home", cascadeOut["detour"])
	require.Equal(t, "proxy", result.Tags.Outbounds["Proxy via WG Home"].Source)
	require.Equal(t, "wg", result.Tags.Outbounds["Proxy via WG Home"].Via)

	viaTunnel := endpointMapOf(t, doc, "WG Home via Proxy")
	require.Equal(t, "Proxy", viaTunnel["detour"])
	require.Equal(t, "proxy", result.Tags.Outbounds["WG Home via Proxy"].Via)
	require.Equal(t, "wg", result.Tags.Outbounds["WG Home via Proxy"].Source)

	require.NotContains(t, result.Dataplane.OwnMarks, uint32(dataplane.OutboundMark))
	detoursResolve(t, result.Config)
	checkTunnelWithEngine(t, uciText)
}

func TestPlanUnreferencedTunnelIsStillEmittedInOrder(t *testing.T) {
	body := "\nconfig source 'unused1'\n\toption type 'tunnel'\n\toption label 'Unused One'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig source 'used'\n\toption type 'tunnel'\n\toption label 'Used Tunnel'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig source 'unused2'\n\toption type 'tunnel'\n\toption label 'Unused Two'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig section 'r'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.com'\n" +
		"\nconfig member\n\toption section 'r'\n\toption source 'used'\n"
	result, uciText := buildTunnelUCI(t, body)
	doc := readTunnelDoc(t, result.Config)
	require.Len(t, doc.Endpoints, 3)
	require.Equal(t, "Unused One", doc.Endpoints[0]["tag"])
	require.Equal(t, "Used Tunnel", doc.Endpoints[1]["tag"])
	require.Equal(t, "Unused Two", doc.Endpoints[2]["tag"])
	checkTunnelWithEngine(t, uciText)
}

func TestPlanTunnelURLTestModesAndUniqueAutoTags(t *testing.T) {
	for _, choice := range []string{model.ChoiceFastest, model.ChoiceLoss, model.ChoiceBalance} {
		t.Run(choice, func(t *testing.T) {
			body := "\nconfig source 'w1'\n\toption type 'tunnel'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
				"\nconfig source 'a1'\n\toption type 'tunnel'\n\toption tunnel_conf " + quoteUCIValue(amneziaWGConfText()) + "\n" +
				"\nconfig section 'vpn'\n\toption label 'VPN'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.org'\n\toption server_choice '" + choice + "'\n" +
				"\nconfig member\n\toption section 'vpn'\n\toption source 'w1'\n" +
				"\nconfig member\n\toption section 'vpn'\n\toption source 'a1'\n"
			result, uciText := buildTunnelUCI(t, body)
			doc := readTunnelDoc(t, result.Config)
			endpoints := tunnelEndpointsByTag(t, doc)
			require.Contains(t, endpoints, "Tunnel")
			require.Contains(t, endpoints, "Tunnel (a1)", "two unlabelled tunnels get distinct auto tags")
			test := tunnelOutboundByTag(doc, "VPN-urltest-out")
			require.NotNil(t, test)
			require.Equal(t, "urltest", test["type"])
			require.ElementsMatch(t, []string{"Tunnel", "Tunnel (a1)"}, tunnelStringsOf(test, "outbounds"))
			if choice != model.ChoiceFastest {
				require.Equal(t, choice, test["mode"])
			}
			detoursResolve(t, result.Config)
			checkTunnelWithEngine(t, uciText)
		})
	}
}

func TestPlanTunnelTagCollisionWithReservedAndRuleTags(t *testing.T) {
	body := "\nconfig source 't1'\n\toption type 'tunnel'\n\toption label 'direct-out'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig section 'direct-out'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.net'\n" +
		"\nconfig member\n\toption section 'direct-out'\n\toption source 't1'\n"
	result, uciText := buildTunnelUCI(t, body)
	doc := readTunnelDoc(t, result.Config)
	endpoints := tunnelEndpointsByTag(t, doc)
	require.Len(t, endpoints, 1)
	var endpointTag string
	for tag := range endpoints {
		endpointTag = tag
	}
	require.NotEqual(t, "direct-out", endpointTag, "tunnel tag yields to Prohod's reserved direct-out tag")
	selectorTag := plan.RuleOutbound(modelConfigOf(t, uciText), "direct-out")
	selector := tunnelOutboundByTag(doc, selectorTag)
	require.NotNil(t, selector)
	require.Contains(t, tunnelStringsOf(selector, "outbounds"), endpointTag)
	detoursResolve(t, result.Config)
	checkTunnelWithEngine(t, uciText)
}

func TestPlanTunnelDetourTargetsAndFailures(t *testing.T) {
	t.Run("direct word and interface target", func(t *testing.T) {
		body := "\nconfig source 'iface'\n\toption type 'interface'\n\toption label 'WAN2'\n\toption interface 'eth1'\n" +
			"\nconfig source 't1'\n\toption type 'tunnel'\n\toption label 'T1'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n\toption tunnel_detour 'iface'\n" +
			"\nconfig source 't2'\n\toption type 'tunnel'\n\toption label 'T2'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n\toption tunnel_detour 'direct'\n" +
			"\nconfig section 'r'\n\toption label 'R'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.com'\n" +
			"\nconfig member\n\toption section 'r'\n\toption source 't1'\n" +
			"\nconfig member\n\toption section 'r'\n\toption source 't2'\n"
		result, uciText := buildTunnelUCI(t, body)
		doc := readTunnelDoc(t, result.Config)
		require.Equal(t, "WAN2", endpointMapOf(t, doc, "T1")["detour"])
		require.NotContains(t, endpointMapOf(t, doc, "T2"), "detour")
		detoursResolve(t, result.Config)
		checkTunnelWithEngine(t, uciText)
	})

	cases := map[string]struct {
		extraSources []string
		t1Conf       string
		t2Conf       string
		t1Detour     string
		t2Detour     string
		absent       []string
		present      []string
	}{
		"self detour":      {t1Detour: "t1", absent: []string{"Tunnel A"}, present: []string{"Tunnel B"}},
		"cycle two":        {t1Detour: "t2", t2Detour: "t1", absent: []string{"Tunnel A", "Tunnel B"}},
		"chain into cycle": {t1Detour: "t2", t2Detour: "t1", extraSources: []string{"t3|Tunnel C|t1"}, absent: []string{"Tunnel A", "Tunnel B", "Tunnel C"}},
		"missing target":   {t1Detour: "gone", absent: []string{"Tunnel A"}, present: []string{"Tunnel B"}},
		"bad ini":          {t1Conf: "not an ini", absent: []string{"Tunnel A"}, present: []string{"Tunnel B"}},
		"listen and detour": {t1Conf: strings.Replace(plainWGConfText(), "[Peer]", "ListenPort = 51822\n[Peer]", 1),
			t1Detour: "t2", absent: []string{"Tunnel A"}, present: []string{"Tunnel B"}},
		"detour target invalid profile": {t1Detour: "t2", t2Conf: "broken", absent: []string{"Tunnel A", "Tunnel B"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t1Conf := tc.t1Conf
			if t1Conf == "" {
				t1Conf = plainWGConfText()
			}
			t2Conf := tc.t2Conf
			if t2Conf == "" {
				t2Conf = plainWGConfText()
			}
			body := "\nconfig source 't1'\n\toption type 'tunnel'\n\toption label 'Tunnel A'\n\toption tunnel_conf " + quoteUCIValue(t1Conf) + "\n"
			if tc.t1Detour != "" {
				body += "\toption tunnel_detour '" + tc.t1Detour + "'\n"
			}
			body += "\nconfig source 't2'\n\toption type 'tunnel'\n\toption label 'Tunnel B'\n\toption tunnel_conf " + quoteUCIValue(t2Conf) + "\n"
			if tc.t2Detour != "" {
				body += "\toption tunnel_detour '" + tc.t2Detour + "'\n"
			}
			for _, extra := range tc.extraSources {
				parts := strings.Split(extra, "|")
				body += "\nconfig source '" + parts[0] + "'\n\toption type 'tunnel'\n\toption label '" + parts[1] + "'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n\toption tunnel_detour '" + parts[2] + "'\n"
			}
			body += "\nconfig section 'r'\n\toption label 'R'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.com'\n" +
				"\nconfig member\n\toption section 'r'\n\toption source 't1'\n" +
				"\nconfig member\n\toption section 'r'\n\toption source 't2'\n"
			result, uciText := buildTunnelUCI(t, body)
			doc := readTunnelDoc(t, result.Config)
			for _, tag := range tc.absent {
				_, found := tunnelEndpointsByTag(t, doc)[tag]
				require.False(t, found, "left-out tunnel %q must not emit an endpoint", tag)
			}
			for _, tag := range tc.present {
				endpointMapOf(t, doc, tag)
			}
			for _, endpoint := range doc.Endpoints {
				require.Equal(t, float64(dataplane.OutboundMark), endpoint["routing_mark"])
			}
			foundNotice := false
			for _, item := range result.Notices {
				if item.Code == notice.InterfaceUnusable {
					foundNotice = true
					require.Equal(t, "tunnel", modelConfigOf(t, uciText).Source(item.Section).Type)
				}
			}
			require.True(t, foundNotice, "expected a tunnel_unusable notice, got %v", result.Notices)
			detoursResolve(t, result.Config)
			checkTunnelWithEngine(t, uciText)
		})
	}
}

func TestPlanTunnelOwnCheckURLsCopyEndpoint(t *testing.T) {
	body := "\nconfig source 't1'\n\toption type 'tunnel'\n\toption label 'Tun'\n\toption tunnel_conf " + quoteUCIValue(plainWGConfText()) + "\n" +
		"\nconfig section 'r1'\n\toption label 'R1'\n\toption user_domain_list_type 'text'\n\tlist user_domains 'example.com'\n\tlist check_url 'https://r1.example/check'\n" +
		"\nconfig member\n\toption section 'r1'\n\toption source 't1'\n"
	result, uciText := buildTunnelUCI(t, body)
	doc := readTunnelDoc(t, result.Config)
	endpointMapOf(t, doc, "Tun")
	endpointMapOf(t, doc, "Tun for R1")
	selector := tunnelOutboundByTag(doc, plan.RuleOutbound(modelConfigOf(t, uciText), "r1"))
	require.NotNil(t, selector)
	require.Contains(t, tunnelStringsOf(selector, "outbounds"), "Tun for R1")
	detoursResolve(t, result.Config)
	checkTunnelWithEngine(t, uciText)
}

func TestPlanTunnelNoTunnelEndpointsInvariant(t *testing.T) {
	result, err := buildTunnelRules(t, "")
	require.NoError(t, err)
	require.Contains(t, string(result.Config), `"endpoints": []`)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(result.Config, &doc))
	list, ok := doc["endpoints"].([]any)
	require.True(t, ok)
	require.Empty(t, list)
}

func TestPlanTunnelUCIMultilineRoundTrip(t *testing.T) {
	conf := plainWGConfText()
	raw := []byte(tunnelTestHead + "\nconfig source 'wg'\n\toption type 'tunnel'\n\toption tunnel_conf " + quoteUCIValue(conf) + "\n")
	parsed, err := uci.Parse(raw)
	require.NoError(t, err)
	reloaded, err := uci.Parse(parsed.Format())
	require.NoError(t, err)
	config, err := model.Load(reloaded)
	require.NoError(t, err)
	require.Len(t, config.Sources, 1)
	require.Equal(t, conf, config.Sources[0].TunnelConf)
	require.True(t, config.Sources[0].Filled())
	_, err = model.ParseWireGuardConf(config.Sources[0].TunnelConf)
	require.NoError(t, err)
	require.True(t, slices.Contains(model.SourceTypes, config.Sources[0].Type))
}
