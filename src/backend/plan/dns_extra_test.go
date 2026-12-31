package plan

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

const dnsDetourFixture = `
config source 'src1'
	option type 'links'
	list link 'socks5://203.0.113.15:1080#s'
config section 'sec1'
	option label 'Proxy Rule'
config member
	option section 'sec1'
	option source 'src1'
`

func buildExtra(t *testing.T, extra string) (*Result, map[string]map[string]any, map[string]any) {
	t.Helper()
	result, err := buildRules(t, extra, nil)
	require.NoError(t, err)
	byTag := dnsServersMap(t, result)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(result.Config, &raw))
	return result, byTag, raw
}

func dnsServersMap(t *testing.T, result *Result) map[string]map[string]any {
	t.Helper()
	var doc struct {
		DNS struct {
			Servers []map[string]any `json:"servers"`
		} `json:"dns"`
	}
	require.NoError(t, json.Unmarshal(result.Config, &doc))
	byTag := make(map[string]map[string]any)
	for _, server := range doc.DNS.Servers {
		byTag[server["tag"].(string)] = server
	}
	return byTag
}

func dnsRuleListOf(t *testing.T, raw map[string]any) []map[string]any {
	t.Helper()
	list := raw["dns"].(map[string]any)["rules"].([]any)
	out := make([]map[string]any, len(list))
	for index, item := range list {
		out[index] = item.(map[string]any)
	}
	return out
}

func ruleIndexMatching(rules []map[string]any, match func(map[string]any) bool) int {
	for index, entry := range rules {
		if match(entry) {
			return index
		}
	}
	return -1
}

func TestDNSServerURIRowsEmitHostAndPort(t *testing.T) {
	rows := dnsRow("udp", "udp://1.1.1.1:5353") +
		dnsRow("udp", "tcp://9.9.9.9:5353") +
		dnsRow("doh", "tls://dns.example:8853") +
		dnsRow("doh", "https://dns.example:8443/dns-query") +
		dnsRow("udp", "udp://[2001:4860:4860::8888]:5353") +
		dnsRow("udp", "8.8.4.4:5353")
	_, servers, _ := buildExtra(t, rows)

	require.Equal(t, "udp", servers["dns-server-1"]["type"])
	require.Equal(t, "1.1.1.1", servers["dns-server-1"]["server"])
	require.Equal(t, float64(5353), servers["dns-server-1"]["server_port"])

	require.Equal(t, "tcp", servers["dns-server-2"]["type"])
	require.Equal(t, "9.9.9.9", servers["dns-server-2"]["server"])
	require.Equal(t, float64(5353), servers["dns-server-2"]["server_port"])

	require.Equal(t, "tls", servers["dns-server-3"]["type"])
	require.Equal(t, "dns.example", servers["dns-server-3"]["server"])
	require.Equal(t, float64(8853), servers["dns-server-3"]["server_port"])
	require.Equal(t, "bootstrap-dns-server", servers["dns-server-3"]["domain_resolver"])

	require.Equal(t, "https", servers["dns-server-4"]["type"])
	require.Equal(t, "dns.example", servers["dns-server-4"]["server"])
	require.Equal(t, float64(8443), servers["dns-server-4"]["server_port"])
	require.Equal(t, "/dns-query", servers["dns-server-4"]["path"])

	require.Equal(t, "udp", servers["dns-server-5"]["type"])
	require.Equal(t, "2001:4860:4860::8888", servers["dns-server-5"]["server"])
	require.Equal(t, float64(5353), servers["dns-server-5"]["server_port"])
	require.Nil(t, servers["dns-server-5"]["domain_resolver"])

	require.Equal(t, float64(5353), servers["dns-server-6"]["server_port"])

	_, servers, _ = buildExtra(t, dnsRow("tcp", "1.1.1.1"))
	require.Equal(t, "tcp", servers["dns-server"]["type"])

	for _, bad := range []string{
		"quic://dns.example:853",
		"https://user:pw@dns.example/dns-query",
		"https://dns.example/dns-query#frag",
		"https://dns.example/dns-query?x=1",
	} {
		_, err := buildRules(t, dnsRow("doh", bad), nil)
		require.Error(t, err, bad)
	}
}

func TestGlobalDNSDetour(t *testing.T) {
	settings := "\toption dns_detour_enabled '1'\n\toption dns_detour_section 'sec1'\n" +
		dnsRow("doh", "https://dns.example/dns-query") + dnsRow("udp", "1.1.1.1") + dnsDetourFixture
	result, servers, raw := buildExtra(t, settings)
	selector := result.Tags.Rules["sec1"].Selector
	require.NotEmpty(t, selector)

	group := servers["dns-server"]
	require.Equal(t, "group", group["type"])
	for _, memberTag := range group["servers"].([]any) {
		member := servers[memberTag.(string)]
		require.Equal(t, selector, member["detour"])
	}
	require.Equal(t, selector, servers["dns-server-1"]["detour"])
	require.Equal(t, selector, servers["dns-server-2"]["detour"])
	require.Equal(t, "bootstrap-dns-server", servers["dns-server-1"]["domain_resolver"])

	route := raw["route"].(map[string]any)
	require.Equal(t, "bootstrap-dns-server", route["default_domain_resolver"])

	bootGroup := servers["bootstrap-dns-server"]
	require.Equal(t, "group", bootGroup["type"])
	members := bootGroup["servers"].([]any)
	require.NotEmpty(t, members)
	for _, m := range members {
		server := servers[m.(string)]
		require.Equal(t, "udp", server["type"])
		require.Nil(t, server["detour"])
		require.Nil(t, server["domain_resolver"])
		require.True(t, model.IsLiteralIP(server["server"].(string)))
	}
	require.Nil(t, servers["fakeip-server"]["detour"])

	// single main server gets detour too, and a provider row stays direct
	_, oneServers, _ := buildExtra(t, "\toption dns_detour_enabled '1'\n\toption dns_detour_section 'sec1'\n"+dnsRow("udp", "9.9.9.9")+dnsDetourFixture)
	require.Equal(t, oneServers["dns-server"]["type"], "udp")
	require.NotNil(t, oneServers["dns-server"]["detour"])
	_, provServers, _ := buildExtra(t, "\toption dns_detour_enabled '1'\n\toption dns_detour_section 'sec1'\n"+dnsRow("provider", "")+dnsDetourFixture)
	require.Nil(t, provServers["dns-server"]["detour"])

	// off by default: no detour keys, default_domain_resolver unchanged
	_, defServers, defRaw := buildExtra(t, dnsRow("doh", "https://dns.example/dns-query")+dnsDetourFixture)
	require.Nil(t, defServers["dns-server"]["detour"])
	require.Equal(t, "dns-server", defRaw["route"].(map[string]any)["default_domain_resolver"])
}

func TestMultipleBootstrapServers(t *testing.T) {
	settings := "\tlist bootstrap_dns_server '1.1.1.1'\n\tlist bootstrap_dns_server '9.9.9.9:5353'\n" +
		dnsRow("doh", "dns.example/dns-query")
	_, servers, _ := buildExtra(t, settings)
	bootGroup := servers["bootstrap-dns-server"]
	require.Equal(t, []any{"bootstrap-last", "bootstrap-last-2"}, bootGroup["servers"])
	require.Equal(t, "order", bootGroup["strategy"])
	require.Equal(t, map[string]any{"type": "udp", "tag": "bootstrap-last", "server": "1.1.1.1", "server_port": float64(53)}, servers["bootstrap-last"])
	require.Equal(t, map[string]any{"type": "udp", "tag": "bootstrap-last-2", "server": "9.9.9.9", "server_port": float64(5353)}, servers["bootstrap-last-2"])
}

func TestStaticHostsPlan(t *testing.T) {
	text := "\toption static_hosts_text '192.168.1.10 nas.example.com nas\nv6.example.com 2001:db8::1 # comment\n'\n"
	fakeSection := "\nconfig section 'secFake'\n\toption user_domain_list_type 'text'\n\toption user_domains_text 'overlap.example'\nconfig member\n\toption section 'secFake'\n\toption source 'src1'\n"
	_, servers, raw := buildExtra(t, text+dnsRow("udp", "1.1.1.1")+dnsDetourFixture+fakeSection)
	hosts := servers["static-hosts-server"]
	require.Equal(t, "hosts", hosts["type"])
	predefined := hosts["predefined"].(map[string]any)
	require.Equal(t, []any{"192.168.1.10"}, predefined["nas.example.com"])
	require.Equal(t, []any{"2001:db8::1"}, predefined["v6.example.com"])

	rules := dnsRuleListOf(t, raw)
	staticIdx := ruleIndexMatching(rules, func(r map[string]any) bool { return r["server"] == "static-hosts-server" })
	require.Greater(t, staticIdx, 0)
	fakeIdx := ruleIndexMatching(rules, func(r map[string]any) bool { return r["server"] == "fakeip-server" && r["rule_set"] != nil })
	if fakeIdx < 0 {
		fakeIdx = ruleIndexMatching(rules, func(r map[string]any) bool { return r["server"] == "fakeip-server" && r["query_type"] != nil })
	}
	require.Greater(t, fakeIdx, staticIdx)
	rule := rules[staticIdx]
	require.Equal(t, "route", rule["action"])
	require.Contains(t, rule["domain"], "nas.example.com")
	require.Equal(t, []any{"A", "AAAA"}, rule["query_type"])
}

func TestUnmatchedDNSModeDirect(t *testing.T) {
	_, servers, raw := buildExtra(t, "\toption unmatched_dns_mode 'direct'\n\toption dns_detour_enabled '1'\n\toption dns_detour_section 'sec1'\n"+dnsRow("doh", "https://dns.example/dns-query")+dnsDetourFixture)
	dns := raw["dns"].(map[string]any)
	require.Equal(t, "direct-dns-server", dns["final"])
	directGroup := servers["direct-dns-server"]
	require.Equal(t, "group", directGroup["type"])
	require.Nil(t, servers["direct-dns-provider"]["detour"])
	for _, m := range directGroup["servers"].([]any) {
		server := servers[m.(string)]
		require.Nil(t, server["detour"])
		if server["type"] == "udp" {
			require.True(t, model.IsLiteralIP(server["server"].(string)))
			require.NotEqual(t, "127.0.0.1", server["server"])
			require.NotEqual(t, "127.0.0.42", server["server"])
		}
	}
	// detoured main group is still present for other rules and never targeted by a loop route rule
	require.NotNil(t, servers["dns-server"])
	routeRules := raw["route"].(map[string]any)["rules"].([]any)
	for _, entry := range routeRules {
		r := entry.(map[string]any)
		if out, ok := r["outbound"].(string); ok {
			require.NotContains(t, out, "dns-server")
		}
	}

	_, _, defaultCfg := buildExtra(t, dnsRow("udp", "1.1.1.1"))
	require.Equal(t, "dns-server", defaultCfg["dns"].(map[string]any)["final"])
	_, _, modeDefault := buildExtra(t, "\toption unmatched_dns_mode 'prohod'\n")
	require.Equal(t, "dns-server", modeDefault["dns"].(map[string]any)["final"])
}

func TestDNSRulesPlan(t *testing.T) {
	base := dnsDetourFixture + dnsRow("udp", "8.8.8.8") +
		"\nconfig section 'secFake'\n\toption user_domain_list_type 'text'\n\toption user_domains_text 'overlap.example'\nconfig member\n\toption section 'secFake'\n\toption source 'src1'\n"
	ruleSecs := `
config dns_rule 'one'
	option label 'One resolver'
	list user_domains 'overlap.example'
	option user_domains_text '.example.com
sub.other.example'
	list dns_server 'udp://1.1.1.1:5353'
config dns_rule 'many'
	list user_domains 'many.example'
	list dns_server 'https://doh1.example/dns-query'
	list dns_server 'https://doh2.example:8443/dns-query'
	option dns_fallback_strategy 'fastest'
	option dns_detour_enabled '1'
	option dns_detour_section 'sec1'
config dns_rule 'off'
	option enabled '0'
	option user_domains_text 'off.example'
`
	resA, err := buildRules(t, base, nil)
	require.NoError(t, err)
	resB, err := buildRules(t, base+ruleSecs, nil)
	require.NoError(t, err)

	var a, b map[string]any
	require.NoError(t, json.Unmarshal(resA.Config, &a))
	require.NoError(t, json.Unmarshal(resB.Config, &b))
	require.Equal(t, len(a["outbounds"].([]any)), len(b["outbounds"].([]any)), "DNS rules must add no outbounds")
	routeA := a["route"].(map[string]any)["rules"].([]any)
	routeB := b["route"].(map[string]any)["rules"].([]any)
	require.Equal(t, len(routeA), len(routeB), "DNS rules must add no route rules")

	serversB := dnsServersMap(t, resB)
	var ruleTags []string
	for tag := range serversB {
		if strings.HasPrefix(tag, "dns-rule-") {
			ruleTags = append(ruleTags, tag)
		}
	}
	// one single server, two group members and one group = 4 DNS servers; none for disabled rule
	require.Len(t, ruleTags, 4)
	require.Nil(t, serversB["dns-rule-off"])

	rules := dnsRuleListOf(t, b)
	oneIdx := ruleIndexMatching(rules, func(r map[string]any) bool {
		d, ok := r["domain_suffix"].([]any)
		return ok && containsAnyString(d, "example.com")
	})
	manyIdx := ruleIndexMatching(rules, func(r map[string]any) bool {
		d, ok := r["domain_suffix"].([]any)
		return ok && containsAnyString(d, "many.example")
	})
	fakeIdx := ruleIndexMatching(rules, func(r map[string]any) bool {
		return r["server"] == "fakeip-server" && r["rule_set"] != nil
	})
	require.Greater(t, oneIdx, -1)
	require.Greater(t, manyIdx, -1)
	require.Greater(t, fakeIdx, oneIdx, "DNSRule must come before section FakeIP rule")
	require.Greater(t, fakeIdx, manyIdx)
	require.Contains(t, rules[oneIdx]["domain_suffix"], "overlap.example")
	require.NotContains(t, rules[oneIdx]["domain_suffix"], "off.example")
	for _, idx := range []int{oneIdx, manyIdx} {
		r := rules[idx]
		require.Equal(t, "route", r["action"])
		require.NotEqual(t, "fakeip-server", r["server"])
		require.Nil(t, r["rewrite_ttl"])
		require.NotEqual(t, tagBootstrapDNSServer, r["server"])
	}

	oneServerTag := rules[oneIdx]["server"].(string)
	require.Equal(t, "udp", serversB[oneServerTag]["type"])
	require.Equal(t, "1.1.1.1", serversB[oneServerTag]["server"])
	require.Equal(t, float64(5353), serversB[oneServerTag]["server_port"])

	manyServerTag := rules[manyIdx]["server"].(string)
	group := serversB[manyServerTag]
	require.Equal(t, "group", group["type"])
	require.Equal(t, "fastest", group["strategy"])
	selector := resB.Tags.Rules["sec1"].Selector
	for _, memberTag := range group["servers"].([]any) {
		member := serversB[memberTag.(string)]
		require.Equal(t, selector, member["detour"])
	}

	// disabled-only rule leaves configuration byte-for-byte identical
	resOff, err := buildRules(t, base+"\nconfig dns_rule 'off'\n\toption enabled '0'\n", nil)
	require.NoError(t, err)
	require.Equal(t, resA.Config, resOff.Config)

	// tags never collide even for sections named like reserved servers
	_, _, collisionRaw := buildExtra(t, "config dns_rule 'dns-server'\n\toption user_domains_text 'x.example'\n\tlist dns_server '1.1.1.1'\n\tlist dns_server '8.8.8.8'\nconfig dns_rule 'dns-server-1'\n\toption user_domains_text 'y.example'\n\tlist dns_server '9.9.9.9'\n")
	seen := make(map[string]bool)
	for _, item := range collisionRaw["dns"].(map[string]any)["servers"].([]any) {
		tag := item.(map[string]any)["tag"].(string)
		require.False(t, seen[tag], "duplicate DNS server tag %s", tag)
		seen[tag] = true
	}
}

func containsAnyString(list []any, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func TestValidateDNATPlanRejectsBadRules(t *testing.T) {
	for _, text := range []string{
		"config settings 'settings'\nconfig dns_rule 'r1'\n\tlist dns_server '1.1.1.1'\n",
	} {
		parsed, err := uci.Parse([]byte(text))
		require.NoError(t, err)
		_, err = model.Load(parsed)
		require.Error(t, err)
	}
}
