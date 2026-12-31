package plan_test

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/prohod/prohod/src/backend/engine"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/plan"
	"github.com/prohod/prohod/src/backend/render"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

const portsSource = `
config source 'own'
	option type 'links'
	list link 'vless://c0ffee00-0000-4000-8000-000000000071@203.0.113.9:443?security=tls&sni=example.com#Own'
`

func buildPorts(t *testing.T, sections string) (*model.Config, *plan.Result) {
	t.Helper()
	text := "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server '8.8.8.8'\n\tlist routing_excluded_ips '192.168.1.99'\n" +
		portsSource + sections
	parsed, err := uci.Parse([]byte(text))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	dir := filepath.Join(t.TempDir(), "rulesets")
	result, err := plan.Build(config, plan.Facts{LANAddress: "192.168.1.1"}, plan.Options{
		RuleSetDir: dir, DecodeLink: engine.DecodeLink, CheckList: engine.CheckRuleSet,
	})
	require.NoError(t, err)

	// stage the rule-set files and have sing-box build the whole configuration
	for _, path := range result.FileOrder {
		require.NoError(t, render.WriteFile(path, result.Files[path]), path)
	}
	_, err = render.Check(result.Config, result.Links)
	require.NoError(t, err, "sing-box must accept combined domain/port and ports-only route rules")
	return config, result
}

func routeRulesOf(t *testing.T, result *plan.Result) []map[string]any {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(result.Config, &doc))
	route := doc["route"].(map[string]any)
	var out []map[string]any
	for _, r := range route["rules"].([]any) {
		out = append(out, r.(map[string]any))
	}
	return out
}

func memberFor(section, source string) string {
	return "config member\n\toption section '" + section + "'\n\toption source '" + source + "'\n"
}

func anyStrings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			out = append(out, item.(string))
		}
		return out
	}
	return nil
}

func anyInts(v any) []int {
	list, _ := v.([]any)
	out := make([]int, 0, len(list))
	for _, item := range list {
		switch n := item.(type) {
		case float64:
			out = append(out, int(n))
		case int:
			out = append(out, n)
		}
	}
	return out
}

func TestPlanPortsNarrowDomainAndDevice(t *testing.T) {
	t.Parallel()
	cfg, result := buildPorts(t, `
config section 'mixed'
	option user_domain_list_type 'dynamic'
	list user_domains 'example.com'
	list ports '443'
	list ports '8000-9000'
	list only_devices '192.168.1.20'
`+memberFor("mixed", "own"))
	require.Equal(t, []string{"443", "8000-9000"}, cfg.Section("mixed").Ports)

	tag := plan.RuleOutbound(cfg, "mixed")
	rules := routeRulesOf(t, result)
	var matched []int
	sniffIndex := -1
	for i, r := range rules {
		if r["action"] == "sniff" && sniffIndex < 0 {
			sniffIndex = i
		}
		if r["outbound"] == tag {
			matched = append(matched, i)
		}
	}
	// mixed singles + ranges: exactly two rules, adjacent, and NO unconditional rule to the
	// section's outbound without port conditions (a port never bypasses the domain match)
	require.Len(t, matched, 2)
	require.Equal(t, matched[0]+1, matched[1], "the two port alternative rules are adjacent")
	require.Greater(t, sniffIndex, -1)
	require.Less(t, sniffIndex, matched[0], "sniff runs before the domain+port rule")

	r0, r1 := rules[matched[0]], rules[matched[1]]
	for _, r := range []map[string]any{r0, r1} {
		require.NotEmpty(t, r["rule_set"], "domain list condition kept on both rules")
		require.Contains(t, anyStrings(r["source_ip_cidr"]), "192.168.1.20", "only_devices kept on both rules")
	}
	if p0 := anyInts(r0["port"]); len(p0) > 0 {
		require.Equal(t, []int{443}, p0)
		require.Equal(t, []any{"8000:9000"}, r1["port_range"])
		_, hasPort1 := r1["port"]
		require.False(t, hasPort1)
	} else {
		require.Equal(t, []any{"8000:9000"}, r0["port_range"])
		require.Equal(t, []int{443}, anyInts(r1["port"]))
	}

	// domain sections are brought to sing-box by FakeIP/subnets, not by port capture
	require.Empty(t, result.Dataplane.PortCaptures)
	require.Contains(t, string(result.Config), "fakeip")
}

func TestPlanPortsRangeOnlyAndPortOnlySections(t *testing.T) {
	t.Parallel()
	cfg, result := buildPorts(t, `
config section 'range_dom'
	option user_domain_list_type 'text'
	option user_domains_text 'range.example.com'
	list ports '8000-9000'

config section 'p_only'
	list ports '443, 8000-9000'
	list only_devices '192.168.1.20/32'

config section 'p_single'
	list ports '8443'

config section 'p_block'
	list ports '9443'

config section 'off'
	option enabled '0'
	list ports '10443'

config section 'nothing'
`+
		memberFor("range_dom", "own")+
		memberFor("p_only", "own")+
		memberFor("p_single", "own")+
		memberFor("p_block", "block")+
		memberFor("off", "own")+
		memberFor("nothing", "own"))

	rules := routeRulesOf(t, result)
	// range-only domain rule: one rule with port_range in sing-box colon form, no port field
	rangeTag := plan.RuleOutbound(cfg, "range_dom")
	var rangeRules []map[string]any
	for _, r := range rules {
		if r["outbound"] == rangeTag {
			rangeRules = append(rangeRules, r)
		}
	}
	require.Len(t, rangeRules, 1)
	require.Equal(t, []any{"8000:9000"}, rangeRules[0]["port_range"])
	_, hasPort := rangeRules[0]["port"]
	require.False(t, hasPort)
	require.NotNil(t, rangeRules[0]["rule_set"])

	// ports-only section: two adjacent rules with ports (and only_devices source_ip_cidr)
	onlyTag := plan.RuleOutbound(cfg, "p_only")
	var onlyRules []map[string]any
	for _, r := range rules {
		if r["outbound"] == onlyTag {
			onlyRules = append(onlyRules, r)
		}
	}
	require.Len(t, onlyRules, 2)
	for _, r := range onlyRules {
		require.Contains(t, anyStrings(r["source_ip_cidr"]), "192.168.1.20/32")
	}

	// single-port section: one rule with port list of int 8443
	singleTag := plan.RuleOutbound(cfg, "p_single")
	var singleRules []map[string]any
	for _, r := range rules {
		if r["outbound"] == singleTag {
			singleRules = append(singleRules, r)
		}
	}
	require.Len(t, singleRules, 1)
	require.Equal(t, []int{8443}, anyInts(singleRules[0]["port"]))

	// block-only section with ports: reject action still narrowed by port
	var blockFound bool
	for _, r := range rules {
		if r["action"] == "reject" && r["port"] != nil {
			ints := anyInts(r["port"])
			if len(ints) == 1 && ints[0] == 9443 {
				blockFound = true
			}
		}
	}
	require.True(t, blockFound, "block section has a reject rule narrowed by its port")

	// disabled section and no-list/no-port section have no route rules of their own
	for _, name := range []string{"off", "nothing"} {
		tag := plan.RuleOutbound(cfg, name)
		for _, r := range rules {
			require.NotEqual(t, tag, r["outbound"])
		}
	}
	for _, exit := range result.Rules {
		if exit.Section == "nothing" {
			require.Equal(t, plan.TakesNoList, exit.Takes)
		}
		if exit.Section == "p_only" {
			require.Empty(t, exit.Takes)
		}
	}

	// firewall intent: captures only from routing ports-only sections that are enabled and route
	require.Len(t, result.Dataplane.PortCaptures, 3)

	// compare by port content explicitly
	wantPorts := [][]uint16{{443, 443}, {8000, 9000}}
	foundMixed := false
	for _, c := range result.Dataplane.PortCaptures {
		if len(c.Ports) == 2 && c.Ports[0].From == 443 && c.Ports[1].From == 8000 {
			foundMixed = true
			require.Equal(t, wantPorts[1][1], uint16(c.Ports[1].To))
			require.Len(t, c.Sources, 1)
			require.Equal(t, "192.168.1.20/32", c.Sources[0].String())
			require.Len(t, c.ExcludeSources, 1)
			require.Equal(t, "192.168.1.99/32", c.ExcludeSources[0].String())
		}
		for _, p := range c.Ports {
			require.NotEqual(t, uint16(10443), p.From, "disabled section is never captured")
		}
	}
	require.True(t, foundMixed)
}
