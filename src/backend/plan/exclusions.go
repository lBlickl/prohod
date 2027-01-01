package plan

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/notice"
)

// excludedDomains cleans, deduplicates and sorts the suffixes of exclude_domains of a section;
// items that are no domain suffix are counted in dropped when it is set.
func excludedDomains(raw []string, text string, dropped *leftOut) []string {
	clean := func(text string) string { return strings.TrimPrefix(model.CleanDomain(text), ".") }
	items := parseItems(strings.Join(raw, "\n")+"\n"+text, clean, model.IsDomainSuffix, dropped)
	sort.Strings(items)
	unique := items[:0]
	for index, item := range items {
		if index == 0 || item != items[index-1] {
			unique = append(unique, item)
		}
	}
	return unique
}

// exclusionsDevicesOK tells whether a section's domain exclusions may act: the section is
// enabled and its device limit, if any, names devices (an empty limit takes nothing, and its
// exclusions must not send other devices' names or connections away from the rule).
func exclusionsDevicesOK(b *builder, section *model.Section) bool {
	if !section.Enabled {
		return false
	}
	devices := b.devicesOf[section.Name]
	return !devices.Limited || len(devices.Devices) > 0
}

// addSectionDomainExclusions puts the direct route rule of excluded_domains before the route
// rule of the section's lists, whether or not those lists are routed now.
func (b *builder) addSectionDomainExclusions(section *model.Section) {
	if !section.Enabled || (len(section.ExcludedDomains) == 0 && section.ExcludedDomainsText == "") {
		return
	}
	var dropped leftOut
	domains := excludedDomains(section.ExcludedDomains, section.ExcludedDomainsText, &dropped)
	b.tellLeftOut(notice.Notice{Code: notice.DomainsLeftOut, Section: section.Name, Field: "excluded_domains"},
		dropped, "no domain", "rule ", b.names.RuleText(section.Name), ", the excluded domains")
	if len(domains) == 0 || !exclusionsDevicesOK(b, section) {
		return
	}
	fields := newObject("action", "route", "inbound", b.proxyInbounds(), "domain_suffix", stringsToAny(domains), "outbound", tagDirectOutbound)
	if devices := b.devicesOf[section.Name]; devices.Limited {
		fields.set("source_ip_cidr", stringsToAny(model.Texts(devices.Devices)))
	}
	b.addRouteRule("", fields)
}

// buildExcludedDomainsDNS routes the domain_suffix questions of excluded_domains of the enabled
// sections to the ordinary DNS server instead of FakeIP, before the FakeIP rule. Items are read
// without tellLeftOut: addSectionDomainExclusions has already told of them.
func (b *builder) buildExcludedDomainsDNS() {
	seen := make(map[string]bool)
	var allDomains []string
	for index := range b.config.Sections {
		section := &b.config.Sections[index]
		if !exclusionsDevicesOK(b, section) {
			continue
		}
		for _, domain := range excludedDomains(section.ExcludedDomains, section.ExcludedDomainsText, nil) {
			if !seen[domain] {
				seen[domain] = true
				allDomains = append(allDomains, domain)
			}
		}
	}
	if len(allDomains) == 0 {
		return
	}
	sort.Strings(allDomains)
	entry := &rule{fields: newObject("action", "route", "server", tagDNSServer, "domain_suffix", stringsToAny(allDomains))}
	at := len(b.dnsRules)
	for index, item := range b.dnsRules {
		if item == b.fakeIPRule {
			at = index
			break
		}
	}
	merged := make([]*rule, 0, len(b.dnsRules)+1)
	merged = append(merged, b.dnsRules[:at]...)
	merged = append(merged, entry)
	merged = append(merged, b.dnsRules[at:]...)
	b.dnsRules = merged
}

// excludeSourceServers drops the servers of source that its exclude_servers names, leaving
// the tags and the indexes of the rest as they were in the whole list. An empty exclude_servers
// returns servers untouched.
func excludeSourceServers(source *model.Source, servers []sourceServer) []sourceServer {
	if len(source.ExcludeServers) == 0 || len(servers) == 0 {
		return servers
	}
	var kept []sourceServer
	for _, server := range servers {
		host, port := outboundHostPort(server.outbound)
		if source.ExcludesServer(server.name, host, port, server.link) ||
			(server.shown != "" && source.ExcludesServer(server.shown, "", "", "")) {
			continue
		}
		kept = append(kept, server)
	}
	return kept
}

// outboundHostPort is the address and the port of an outbound (or of the first peer of a
// tunnel endpoint) as text, without a trailing ".0" on a number.
func outboundHostPort(o *object) (string, string) {
	if o == nil {
		return "", ""
	}
	hostValue, _ := o.get("server")
	portValue, _ := o.get("server_port")
	host, port := portValueText(hostValue), portValueText(portValue)
	if host == "" {
		if peersValue, found := o.get("peers"); found {
			if peers, isList := peersValue.([]any); isList && len(peers) > 0 {
				if peer, isObject := peers[0].(*object); isObject {
					address, _ := peer.get("address")
					peerPort, _ := peer.get("port")
					host, port = portValueText(address), portValueText(peerPort)
				}
			}
		}
	}
	return host, port
}

func portValueText(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		text := typed.String()
		if strings.ContainsAny(text, ".eE") {
			if number, err := strconv.ParseFloat(text, 64); err == nil {
				return strconv.FormatFloat(number, 'f', -1, 64)
			}
		}
		return text
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(typed), 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	case int8:
		return strconv.FormatInt(int64(typed), 10)
	case int16:
		return strconv.FormatInt(int64(typed), 10)
	case int32:
		return strconv.FormatInt(int64(typed), 10)
	case int64:
		return strconv.FormatInt(typed, 10)
	case uint:
		return strconv.FormatUint(uint64(typed), 10)
	case uint8:
		return strconv.FormatUint(uint64(typed), 10)
	case uint16:
		return strconv.FormatUint(uint64(typed), 10)
	case uint32:
		return strconv.FormatUint(uint64(typed), 10)
	case uint64:
		return strconv.FormatUint(typed, 10)
	default:
		return ""
	}
}
