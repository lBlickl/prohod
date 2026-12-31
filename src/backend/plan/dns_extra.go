package plan

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/prohod/prohod/src/backend/dataplane"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/notice"
	E "github.com/sagernet/sing/common/exceptions"
)

type bootstrapIP struct {
	host string
	port int
}

// bootstrapParsed are the literal IP bootstrap servers of settings (deduplicated,
// order kept). One bad item of a single legacy option falls back to the default with a
// notice, as BootstrapLast did; multiple entries were validated by ValidateDNS.
func (b *builder) bootstrapParsed() []bootstrapIP {
	lasts := b.config.Settings.BootstrapLasts()
	if len(lasts) == 0 {
		lasts = []string{model.DefaultBootstrapDNSServer}
	}
	var result []bootstrapIP
	for _, raw := range lasts {
		host, port, err := model.ParseBootstrapDNS(raw)
		if err != nil {
			host, port = model.DefaultBootstrapDNSServer, 53
			b.tell(notice.Notice{Code: notice.SettingReplaced, Section: notice.SectionSettings, Field: "bootstrap_dns_server", Names: []string{raw}, Args: []string{model.DefaultBootstrapDNSServer}},
				"bootstrap_dns_server ", strconv.Quote(raw), " is not a usable IP literal: ", model.DefaultBootstrapDNSServer, " is used")
		}
		item := bootstrapIP{host: host, port: port}
		duplicate := false
		for _, have := range result {
			if have == item {
				duplicate = true
				break
			}
		}
		if !duplicate {
			result = append(result, item)
		}
	}
	return result
}

// dnsDetourTag is the selector outbound tag of the route section sectionName (validated
// by model): never a raw label concatenation, always the builder's ruleOutbound tag.
func (b *builder) dnsDetourTag(sectionName string, selfName string) (string, error) {
	if err := b.config.ValidateDNSDetourTarget(sectionName, selfName); err != nil {
		return "", err
	}
	return b.ruleOutbound(sectionName), nil
}

// buildDirectUnmatchedServers makes the direct DNS group of unmatched_dns_mode "direct":
// direct UDP queries to the bootstrap IP literals first, then the provider's servers.
// Neither member points at dnsmasq, so queries never come back to prohod's inbound.
func (b *builder) buildDirectUnmatchedServers() {
	var memberTags []string
	for index, item := range b.bootstrapParsed() {
		tag := tagDirectDNSServer + "-bootstrap-" + strconv.Itoa(index+1)
		b.dnsServers = append(b.dnsServers, newObject("type", "udp", "tag", tag, "server", item.host, "server_port", item.port))
		memberTags = append(memberTags, tag)
	}
	b.dnsServers = append(b.dnsServers, newObject("type", "provider", "tag", tagDirectDNSProvider))
	memberTags = append(memberTags, tagDirectDNSProvider)
	b.dnsServers = append(b.dnsServers, newObject("type", "group", "tag", tagDirectDNSServer, "servers", stringsToAny(memberTags), "strategy", model.DNSModeOrder))
}

// buildExtraDNS adds static hosts and dns_rule blocks: their DNS servers to dns.servers
// and their DNS rules just before the section FakeIP rule (after the built-in HTTPS/SVCB
// and use-application-dns.net refusals and the NTP rule). DNS rules add no route rule,
// no outbound and no member row. They never shadow the readiness or check names.
func (b *builder) buildExtraDNS() error {
	var insert []*rule

	if strings.TrimSpace(b.config.Settings.StaticHostsText) != "" {
		hosts, err := model.ParseStaticHosts(b.config.Settings.StaticHostsText)
		if err != nil {
			return E.Cause(err, "static_hosts_text")
		}
		predefined := new(object)
		for _, name := range hosts.Domains {
			predefined.set(name, stringsToAny(hosts.Predefined[name]))
		}
		b.dnsServers = append(b.dnsServers, newObject("type", "hosts", "tag", tagStaticHostsServer, "predefined", predefined))
		insert = append(insert, &rule{fields: newObject(
			"action", "route", "server", tagStaticHostsServer,
			"query_type", []any{"A", "AAAA"}, "domain", stringsToAny(hosts.Domains),
		)})
	}

	internalDomains := []string{dataplane.ReadinessName}
	if b.options.CheckNames.Suffix != "" {
		internalDomains = append(internalDomains, b.options.CheckNames.Suffix)
	}

	for index := range b.config.DNSRules {
		ruleCfg := &b.config.DNSRules[index]
		if !ruleCfg.Enabled {
			continue
		}
		name := tagPart(ruleCfg.Name)
		owner := "dns_rule\x00" + ruleCfg.Name + "\x00"

		detour := ""
		if ruleCfg.DNSDetourEnabled {
			tag, err := b.dnsDetourTag(ruleCfg.DNSDetourSection, ruleCfg.Name)
			if err != nil {
				return E.Cause(err, "dns_rule ", ruleCfg.Name)
			}
			detour = tag
		}

		var uris []string
		for _, raw := range ruleCfg.Servers() {
			if !containsStringList(uris, raw) {
				uris = append(uris, raw)
			}
		}
		var serverTag string
		if len(uris) == 1 {
			serverTag = b.claim("dns-rule-"+name, owner+"single")
			obj, err := b.dnsRuleServerObject(uris[0], serverTag, detour, ruleCfg.Name)
			if err != nil {
				return err
			}
			b.dnsServers = append(b.dnsServers, obj)
		} else {
			groupTag := b.claim("dns-rule-"+name, owner+"group")
			var members []string
			for position, uri := range uris {
				memberTag := b.claim("dns-rule-"+name+"-"+strconv.Itoa(position+1), owner+"member\x00"+strconv.Itoa(position))
				obj, err := b.dnsRuleServerObject(uri, memberTag, detour, ruleCfg.Name)
				if err != nil {
					return err
				}
				b.dnsServers = append(b.dnsServers, obj)
				members = append(members, memberTag)
			}
			strategy := ruleCfg.DNSFallbackStrategy
			if strategy != model.DNSModeFastest {
				strategy = model.DNSModeOrder
			}
			b.dnsServers = append(b.dnsServers, newObject("type", "group", "tag", groupTag, "servers", stringsToAny(members), "strategy", strategy))
			serverTag = groupTag
		}

		var domains []string
		for _, domain := range ruleCfg.Domains() {
			internal := false
			bare := strings.TrimPrefix(strings.ToLower(domain), ".")
			for _, own := range internalDomains {
				own = strings.ToLower(strings.TrimPrefix(own, "."))
				if bare == own || strings.HasSuffix(bare, "."+own) {
					internal = true
					break
				}
			}
			if internal {
				b.logOnly("dns_rule ", ruleCfg.Name, ": domain ", domain, " belongs to prohod's own readiness/check names: left out of the DNS rule")
				continue
			}
			domains = append(domains, domain)
		}
		if len(domains) == 0 {
			return E.New("dns_rule ", ruleCfg.Name, " has no domains left after excluding prohod's internal check names")
		}
		insert = append(insert, &rule{fields: newObject("action", "route", "server", serverTag, "domain_suffix", stringsToAny(domains))})
	}

	if len(insert) == 0 {
		return nil
	}
	at := len(b.dnsRules)
	for index, entry := range b.dnsRules {
		if entry == b.fakeIPRule {
			at = index
			break
		}
	}
	merged := make([]*rule, 0, len(b.dnsRules)+len(insert))
	merged = append(merged, b.dnsRules[:at]...)
	merged = append(merged, insert...)
	merged = append(merged, b.dnsRules[at:]...)
	b.dnsRules = merged
	return nil
}

func (b *builder) dnsRuleServerObject(raw string, tag string, detour string, ruleName string) (*object, error) {
	parsed, err := model.ParseDNSServer(raw, "udp")
	if err != nil {
		return nil, E.Cause(err, "dns_rule ", ruleName, " dns_server ", strconv.Quote(raw))
	}
	if (parsed.Transport == "udp" || parsed.Transport == "tcp") && parsed.Port == 53 && !b.config.Settings.DontTouchDHCP {
		if addr, err := netip.ParseAddr(parsed.Host); err == nil {
			addr = addr.WithZone("").Unmap()
			for _, own := range b.facts.DNSAtRouter {
				if own.Contains(addr) {
					return nil, E.New("dns_rule ", ruleName, " DNS server ", raw, " is this router itself (dnsmasq forwards to prohod): a question would loop")
				}
			}
		}
	}
	var resolver string
	if !model.IsLiteralIP(parsed.Host) {
		resolver = tagBootstrapDNSServer
	}
	return parsedDNSServer(parsed, tag, resolver, detour), nil
}

func tagPart(name string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, name)
}

func containsStringList(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}
	return false
}
