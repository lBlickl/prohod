package plan

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/notice"
	"github.com/prohod/prohod/src/backend/uci"

	"github.com/stretchr/testify/require"
)

func decodeExclusionLink(link string) ([]byte, []string, error) {
	parsed, err := url.Parse(link)
	if err != nil {
		return nil, nil, err
	}
	port := 443
	if text := parsed.Port(); text != "" {
		if port, err = strconv.Atoi(text); err != nil {
			return nil, nil, err
		}
	}
	content, err := json.Marshal(map[string]any{
		"type":        "vless",
		"server":      parsed.Hostname(),
		"server_port": port,
		"tag":         parsed.Fragment,
	})
	return content, nil, err
}

func buildExclusions(t *testing.T, settings string, servers map[string][]SubscriptionServer) *Result {
	t.Helper()
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	result, err := Build(config, Facts{}, Options{DecodeLink: decodeExclusionLink, Servers: servers})
	require.NoError(t, err)
	return result
}

func buildDeviceRoutesFor(t *testing.T, settings string) *DeviceRoutes {
	t.Helper()
	parsed, err := uci.Parse([]byte(exitHead + settings))
	require.NoError(t, err)
	config, err := model.Load(parsed)
	require.NoError(t, err)
	routes, err := BuildDeviceRoutes(config, Facts{}, Options{DecodeLink: decodeExclusionLink})
	require.NoError(t, err)
	return routes
}

type exclusionConfig struct {
	DNS struct {
		Rules []map[string]any `json:"rules"`
	} `json:"dns"`
	Route struct {
		Rules []map[string]any `json:"rules"`
	} `json:"route"`
}

func readExclusionConfig(t *testing.T, result *Result) exclusionConfig {
	t.Helper()
	var config exclusionConfig
	require.NoError(t, json.Unmarshal(result.Config, &config))
	return config
}

func TestExcludedDomainsRouteAndDNS(t *testing.T) {
	t.Parallel()
	mainSection := "\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'main.example'\n"
	mainMember := "\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source 'own'\n"
	baseSettings := linksSource("own", "vless://u@own.example:443#Own") + mainSection + mainMember
	settings := linksSource("own", "vless://u@own.example:443#Own") + mainSection +
		"\tlist excluded_domains 'example.com'\n" +
		"\tlist excluded_domains '.sub.example.org'\n" +
		"\tlist excluded_domains 'Example.COM'\n" +
		"\tlist excluded_domains 'bad_domain'\n" +
		"\tlist excluded_domains 'vless://u@off.example:443'\n" +
		mainMember +
		"\nconfig section 'off'\n\toption enabled '0'\n\tlist user_domains 'off.example'\n\tlist excluded_domains 'off.example'\n"
	result := buildExclusions(t, settings, nil)
	config := readExclusionConfig(t, result)

	directAt, targetAt := -1, -1
	for index, rule := range config.Route.Rules {
		if rule["outbound"] == tagDirectOutbound && rule["domain_suffix"] != nil {
			directAt = index
			require.Equal(t, []any{"example.com", "sub.example.org"}, rule["domain_suffix"])
			require.Equal(t, "route", rule["action"])
			require.NotNil(t, rule["inbound"])
		}
		if rule["outbound"] == "main-out" {
			targetAt = index
		}
	}
	require.GreaterOrEqual(t, directAt, 0, "no direct rule for excluded_domains")
	require.Greater(t, targetAt, directAt, "exclusions must go before the lists of the section")
	require.Equal(t, directAt+1, targetAt)

	dnsAt, fakeIPAt := -1, -1
	for index, rule := range config.DNS.Rules {
		if rule["server"] == tagDNSServer && jsonEqual(rule["domain_suffix"], []any{"example.com", "sub.example.org"}) {
			dnsAt = index
		}
		if rule["server"] == tagFakeIPServer {
			fakeIPAt = index
		}
	}
	require.GreaterOrEqual(t, dnsAt, 0, "no DNS rule of excluded_domains to dns-server")
	require.Greater(t, fakeIPAt, dnsAt, "DNS exclusions must precede the FakeIP rule")

	var domainNotices int
	for _, n := range result.Notices {
		if n.Code == notice.DomainsLeftOut {
			domainNotices++
			require.Equal(t, "excluded_domains", n.Field)
			require.Equal(t, "main", n.Section)
			require.Equal(t, 2, n.Count)
		}
	}
	require.Equal(t, 1, domainNotices, "dropped excluded domains are told once, not again by DNS")

	base := buildExclusions(t, baseSettings, nil)
	require.Empty(t, base.Notices)
	require.Equal(t, base.Files, result.Files, "no rule-set file is added for exclusions")
	require.Equal(t, buildDeviceRoutesFor(t, baseSettings), buildDeviceRoutesFor(t, settings), "DeviceRoutes do not change")

	// an excluded_domains with nothing valid in it changes no config, file or notice of blanks
	blankOnly := buildExclusions(t, linksSource("own", "vless://u@own.example:443#Own")+mainSection+
		"\tlist excluded_domains ' '\n"+mainMember, nil)
	require.Equal(t, base.Config, blankOnly.Config)
	require.Equal(t, base.Files, blankOnly.Files)
	require.Equal(t, base.Notices, blankOnly.Notices)
}

func TestExcludedDomainsTextRouteAndDNS(t *testing.T) {
	t.Parallel()
	mainSection := "\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'main.example'\n"
	mainMember := "\nconfig member\n\toption section 'main'\n\toption role 'server'\n\toption source 'own'\n"
	base := buildExclusions(t, linksSource("own", "vless://u@own.example:443#Own")+mainSection+mainMember, nil)

	// excluded_domains_text alone: lines, commas, spaces, comments and blank lines
	textOnly := buildExclusions(t, linksSource("own", "vless://u@own.example:443#Own")+mainSection+
		"\toption excluded_domains_text 'sub.b.example, a.example // comment about a.example\n\nhttps://c.example // trailing comment\n.sub.b.example'\n"+mainMember, nil)
	textConfig := readExclusionConfig(t, textOnly)
	wantDomains := []any{"a.example", "c.example", "sub.b.example"}
	directAt, targetAt := -1, -1
	directCount := 0
	for index, rule := range textConfig.Route.Rules {
		if rule["outbound"] == tagDirectOutbound && rule["domain_suffix"] != nil {
			directCount++
			directAt = index
			require.Equal(t, wantDomains, rule["domain_suffix"])
		}
		if rule["outbound"] == "main-out" {
			targetAt = index
		}
	}
	require.Equal(t, 1, directCount)
	require.GreaterOrEqual(t, directAt, 0)
	require.Greater(t, targetAt, directAt)

	dnsAt, fakeIPAt := -1, -1
	dnsCount := 0
	for index, rule := range textConfig.DNS.Rules {
		if rule["server"] == tagDNSServer && rule["domain_suffix"] != nil {
			dnsCount++
			require.Equal(t, wantDomains, rule["domain_suffix"])
			dnsAt = index
		}
		if rule["server"] == tagFakeIPServer {
			fakeIPAt = index
		}
	}
	require.Equal(t, 1, dnsCount)
	require.GreaterOrEqual(t, dnsAt, 0)
	require.Greater(t, fakeIPAt, dnsAt)
	require.Empty(t, textOnly.Notices)

	// list and text together merge into one rule and one notice for invalid tokens of both
	both := buildExclusions(t, linksSource("own", "vless://u@own.example:443#Own")+mainSection+
		"\tlist excluded_domains 'b.example'\n\tlist excluded_domains '.list.example'\n\tlist excluded_domains 'bad_domain'\n"+
		"\toption excluded_domains_text 'sub.b.example, list.example // comment\nother.example bad_domain'\n"+mainMember, nil)
	bothConfig := readExclusionConfig(t, both)
	wantMerged := []any{"b.example", "list.example", "other.example", "sub.b.example"}
	bothDirectCount := 0
	for _, rule := range bothConfig.Route.Rules {
		if rule["outbound"] == tagDirectOutbound && rule["domain_suffix"] != nil {
			bothDirectCount++
			require.Equal(t, wantMerged, rule["domain_suffix"])
		}
	}
	require.Equal(t, 1, bothDirectCount)
	bothDNSCount := 0
	for _, rule := range bothConfig.DNS.Rules {
		if rule["server"] == tagDNSServer && rule["domain_suffix"] != nil {
			bothDNSCount++
			require.Equal(t, wantMerged, rule["domain_suffix"])
		}
	}
	require.Equal(t, 1, bothDNSCount)
	var domainNotices int
	for _, n := range both.Notices {
		if n.Code == notice.DomainsLeftOut {
			domainNotices++
			require.Equal(t, "excluded_domains", n.Field)
			require.Equal(t, "main", n.Section)
			require.Equal(t, 2, n.Count)
		}
	}
	require.Equal(t, 1, domainNotices)

	// blank text changes nothing
	blankText := buildExclusions(t, linksSource("own", "vless://u@own.example:443#Own")+mainSection+
		"\toption excluded_domains_text '\\n  // only a comment\\n'\n"+mainMember, nil)
	require.Equal(t, base.Config, blankText.Config)
	require.Equal(t, base.Notices, blankText.Notices)
}

func TestExcludedDomainsDevicesAndExitNone(t *testing.T) {
	t.Parallel()
	limitedText := limited("tv", row("server", "own"), "\tlist only_devices '192.168.78.10'\n\tlist excluded_domains 'example.com'\n")
	result := buildExclusions(t, devicesSource+limitedText, nil)
	config := readExclusionConfig(t, result)
	var direct map[string]any
	for _, rule := range config.Route.Rules {
		if rule["domain_suffix"] != nil {
			direct = rule
		}
	}
	require.NotNil(t, direct)
	require.Equal(t, tagDirectOutbound, direct["outbound"])
	require.Equal(t, []any{"192.168.78.10"}, direct["source_ip_cidr"])

	// an only_devices of nothing valid takes no device: its exclusions must not catch other devices
	emptyLimit := limited("tv", row("server", "own"), "\tlist only_devices 'nonsense'\n\tlist excluded_domains 'example.com'\n")
	emptyResult := buildExclusions(t, devicesSource+emptyLimit, nil)
	emptyConfig := readExclusionConfig(t, emptyResult)
	for _, rule := range emptyConfig.Route.Rules {
		require.Nil(t, rule["domain_suffix"])
	}
	for _, rule := range emptyConfig.DNS.Rules {
		require.NotEqual(t, []any{"example.com"}, rule["domain_suffix"])
	}

	// a section that has no server yet (ExitNone) still sends its excluded domains directly
	noneSettings := "\nconfig source 'unfilled'\n\toption type 'subscription'\n" +
		"\nconfig section 'waiting'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'main.example'\n\tlist excluded_domains 'direct.example'\n" +
		"\nconfig member\n\toption section 'waiting'\n\toption role 'server'\n\toption source 'unfilled'\n"
	noneConfig := readExclusionConfig(t, buildExclusions(t, noneSettings, nil))
	found := false
	for _, rule := range noneConfig.Route.Rules {
		if rule["outbound"] == tagDirectOutbound && rule["domain_suffix"] != nil {
			found = true
			require.Equal(t, []any{"direct.example"}, rule["domain_suffix"])
		}
	}
	require.True(t, found, "exclusions of a section with ExitNone still route directly")

	// with ResolveRealIPForRouting the exclusion stands before resolve, which stands before the rule
	resolveSettings := devicesSource + limited("tv", row("server", "own"), "\toption resolve_real_ip_for_routing '1'\n\tlist excluded_domains 'example.com'\n")
	resolveConfig := readExclusionConfig(t, buildExclusions(t, resolveSettings, nil))
	exclAt, resolveAt, targetAt := -1, -1, -1
	for index, rule := range resolveConfig.Route.Rules {
		if rule["domain_suffix"] != nil && rule["outbound"] == tagDirectOutbound {
			exclAt = index
		}
		if rule["action"] == "resolve" && rule["rule_set"] != nil {
			resolveAt = index
		}
		if rule["outbound"] == "tv-out" {
			targetAt = index
		}
	}
	require.GreaterOrEqual(t, exclAt, 0)
	require.Greater(t, resolveAt, exclAt)
	require.Greater(t, targetAt, resolveAt)
}

func TestExcludeServersLinks(t *testing.T) {
	t.Parallel()
	settings := "\nconfig source 'own'\n\toption type 'links'\n\toption label 'own'\n" +
		"\tlist link 'vless://u@a.example:8443#USA%20AI-1'\n" +
		"\tlist link 'vless://u@b.example:443#Server%20B'\n" +
		"\tlist link 'vless://u@[2001:db8::5]:443#v6'\n"

	excluded := settings +
		"\tlist exclude_servers 'usa ai-1'\n" +
		"\tlist exclude_servers 'b.example:443'\n"
	result := buildExclusions(t, excluded+ruleText("main", row("server", "own")), nil)
	config, _ := outboundsOf(t, result)
	ownServers := 0
	for _, tagOf := range result.Tags.Outbounds {
		if tagOf.Source == "own" {
			ownServers++
		}
	}
	require.Equal(t, 1, ownServers)
	require.NotContains(t, result.Tags.Outbounds, "own: USA AI-1")
	require.NotContains(t, result.Tags.Outbounds, "own: Server B")
	require.Contains(t, result.Tags.Outbounds, "own: v6")
	for _, outbound := range config.Outbounds {
		require.NotEqual(t, "own: USA AI-1", outbound.Tag)
		require.NotEqual(t, "own: Server B", outbound.Tag)
	}

	// excluding by host alone takes every port of the address
	byHost := buildExclusions(t, settings+"\tlist exclude_servers '2001:db8::5'\n"+ruleText("main", row("server", "own")), nil)
	_, hostOutbounds := outboundsOf(t, byHost)
	require.Equal(t, []string{"own: USA AI-1", "own: Server B"}, hostOutbounds["main-urltest-out"].Outbounds)

	// excluding all servers leaves an empty source: the rule refuses as any empty source does
	all := buildExclusions(t, settings+
		"\tlist exclude_servers 'a.example'\n\tlist exclude_servers 'b.example'\n\tlist exclude_servers '2001:db8::5'\n"+
		ruleText("main", row("server", "own")), nil)
	_, allOutbounds := outboundsOf(t, all)
	require.NotContains(t, all.Tags.Outbounds, "own: Server B")
	for tag, tagOf := range all.Tags.Outbounds {
		require.NotEqual(t, "own", tagOf.Source, tag)
	}
	require.NotContains(t, allOutbounds["main-out"].Outbounds, "own: Server B")
}

func TestExcludeServersSubscriptionKeepsTags(t *testing.T) {
	t.Parallel()
	servers := map[string][]SubscriptionServer{"prov": subscriptionList("A", "B", "C")}
	source := func(excludes ...string) string {
		text := "\nconfig source 'prov'\n\toption type 'subscription'\n\toption label 'prov'\n\toption url 'https://sub.example/x'\n"
		for _, item := range excludes {
			text += "\tlist exclude_servers '" + item + "'\n"
		}
		return text
	}
	body := ruleText("main", row("server", "prov"))

	base := buildExclusions(t, source()+body, servers)
	_, baseOutbounds := outboundsOf(t, base)
	require.Equal(t, []string{"prov: A", "prov: B", "prov: C"}, baseOutbounds["main-urltest-out"].Outbounds)

	result := buildExclusions(t, source("A", "sc.example:443")+body, servers)
	_, outbounds := outboundsOf(t, result)
	require.Equal(t, []string{"prov: B"}, outbounds["main-urltest-out"].Outbounds, "prov: B keeps its tag and is not renumbered to prov: A")
	require.Contains(t, result.Tags.Outbounds, "prov: B")
	require.NotContains(t, result.Tags.Outbounds, "prov: A")
	require.NotContains(t, result.Tags.Outbounds, "prov: C")
}

func exclusionWGConf() string {
	key := func(fill byte) string {
		raw := make([]byte, 32)
		for index := range raw {
			raw[index] = fill
		}
		return base64.StdEncoding.EncodeToString(raw)
	}
	return "[Interface]\nPrivateKey = " + key(11) + "\nAddress = 10.20.0.2/32\n" +
		"\n[Peer]\nPublicKey = " + key(12) + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
}

func TestExcludeServersTunnel(t *testing.T) {
	t.Parallel()
	source := func(excludes ...string) string {
		text := "\nconfig source 'wg'\n\toption type 'tunnel'\n\toption tunnel_conf '" + exclusionWGConf() + "'\n"
		for _, item := range excludes {
			text += "\tlist exclude_servers '" + item + "'\n"
		}
		return text
	}
	body := linksSource("proxy", "socks5://127.0.0.1:1080") +
		"\nconfig section 'main'\n\toption user_domain_list_type 'dynamic'\n\tlist user_domains 'example.com'\n" +
		"\nconfig member\n\toption section 'main'\n\toption source 'wg'\n" +
		"\nconfig member\n\toption section 'main'\n\toption source 'proxy'\n"

	unchanged := buildExclusions(t, source()+body, nil)
	foundTunnel := false
	for _, tagOf := range unchanged.Tags.Outbounds {
		if tagOf.Source == "wg" {
			foundTunnel = true
		}
	}
	require.True(t, foundTunnel, "tunnel source wg is present without exclusions")

	for _, item := range []string{"192.0.2.10:51820", "192.0.2.10", "wg"} {
		result := buildExclusions(t, source(item)+body, nil)
		var raw struct {
			Endpoints []map[string]any `json:"endpoints"`
		}
		require.NoError(t, json.Unmarshal(result.Config, &raw), item)
		require.Empty(t, raw.Endpoints, "endpoint of excluded tunnel must not be emitted (%s)", item)
		for tag, tagOf := range result.Tags.Outbounds {
			require.NotEqual(t, "wg", tagOf.Source, tag)
		}
		require.Empty(t, result.Notices, "no error notice for a server excluded on purpose (%s)", item)
		logged := false
		for _, line := range result.Warnings {
			if strings.Contains(line, "left out by exclude_servers") {
				logged = true
			}
		}
		require.True(t, logged, "log line about excluded tunnel is written (%s)", item)
	}
}
