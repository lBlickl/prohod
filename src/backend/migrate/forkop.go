package migrate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prohod/prohod/src/backend/uci"
	E "github.com/sagernet/sing/common/exceptions"
)

// prohodCommunityNames are the names of plan.CommunityLists (kept here so migrate does not
// import plan): Forkop community lists outside this set have no equivalent in allow-domains.
var prohodCommunityNames = map[string]bool{
	"russia_inside": true, "russia_outside": true, "ukraine_inside": true, "geoblock": true,
	"block": true, "porn": true, "news": true, "anime": true, "youtube": true,
	"hdrezka": true, "tiktok": true, "google_ai": true, "google_play": true, "hodca": true,
	"discord": true, "meta": true, "twitter": true, "cloudflare": true, "cloudfront": true,
	"digitalocean": true, "hetzner": true, "ovh": true, "telegram": true, "roblox": true,
	"google_meet": true,
}

var prohodExcludeProtocols = map[string]string{
	"vless": "vless", "vmess": "vmess", "trojan": "trojan", "shadowsocks": "shadowsocks", "ss": "shadowsocks",
	"hysteria2": "hysteria2", "hy2": "hysteria2", "hysteria": "hysteria", "tuic": "tuic", "anytls": "anytls",
	"naive": "naive", "socks": "socks", "socks5": "socks", "http": "http", "https": "http",
	"trusttunnel": "trusttunnel", "mieru": "mieru",
}

// LooksLikeForkop tells whether a parsed UCI file is a Forkop/Podkop Plus configuration
// (rather than Prohod/podkop-experimental format 2 or Podkop 0.7).
func LooksLikeForkop(parsed *uci.Package) bool {
	if parsed == nil {
		return false
	}
	if settings := parsed.Section("settings"); settings != nil {
		version := strings.TrimSpace(settings.Get("config_version"))
		if strings.HasPrefix(version, "1.0") || strings.HasPrefix(version, "2.0") {
			return true
		}
	}
	for _, section := range parsed.Sections {
		switch section.Type {
		case "connection_link", "subscription_url", "section_interface", "tunnel", "tunnel_peer", "urltest", "fallback_group", "fallback_level":
			return true
		}
	}
	for _, section := range parsed.SectionsOfType("section") {
		if section.Get("action") != "" {
			return true
		}
	}
	return false
}

// ConvertAnyImport converts Prohod format-2, Podkop 0.7, podkop-exp 0.8 (via ConvertImport)
// or Forkop UCI settings to a new Prohod format-2 package. sourceHint is auto, prohod, podkop or forkop.
func ConvertAnyImport(content []byte, sourceHint string) (pkg *uci.Package, format string, notes []string, err error) {
	hint := strings.ToLower(strings.TrimSpace(sourceHint))
	if hint == "" {
		hint = "auto"
	}
	switch hint {
	case "auto":
		parsed, parseErr := uci.Parse(content)
		if parseErr != nil {
			return nil, "", nil, E.Cause(parseErr, "parse the source settings")
		}
		if LooksLikeForkop(parsed) {
			hint = "forkop"
		} else {
			hint = "podkop"
		}
	case "prohod", "podkop", "forkop":
	default:
		return nil, "", nil, E.New("unknown import source ", strconv.Quote(sourceHint), ": expected auto, prohod, podkop or forkop")
	}
	if hint == "forkop" {
		pkg, notes, err := ConvertForkop(content)
		if err != nil {
			return nil, "", nil, err
		}
		return pkg, "forkop", notes, nil
	}
	pkg, convNotes, convErr := ConvertImport(content)
	if convErr != nil {
		return nil, "", nil, convErr
	}
	return pkg, hint, convNotes, nil
}

type forkopNames struct{ used map[string]bool }

func newForkopNames() *forkopNames {
	return &forkopNames{used: map[string]bool{"settings": true, "direct": true, "block": true}}
}

func (g *forkopNames) next(prefix, seed string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(seed) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	tail := strings.Trim(b.String(), "_")
	if tail == "" {
		tail = "item"
	}
	name := prefix + "_" + tail
	for i := 2; g.used[name]; i++ {
		name = prefix + "_" + tail + "_" + strconv.Itoa(i)
	}
	g.used[name] = true
	return name
}

func forkopList(s *uci.Section, key string) []string {
	if s == nil {
		return nil
	}
	if s.IsList(key) {
		return s.List(key)
	}
	return strings.Fields(s.Get(key))
}

func forkopCleanLines(text string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		out = append(out, line)
	}
	return out
}

func forkopDomainToken(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, "full:") {
		token = strings.TrimPrefix(token, "full:")
	}
	if strings.HasPrefix(token, ".") {
		token = token[1:]
	}
	token = strings.TrimSuffix(token, ".")
	if token == "" || len(token) > 253 || strings.Contains(token, "/") || strings.Contains(token, ":") {
		return "", false
	}
	if strings.ContainsAny(token, " \t\r\n\"'\\") || !strings.Contains(token, ".") {
		return "", false
	}
	return token, true
}

func forkopIPOrPrefix(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if strings.Contains(token, "/") {
		p, err := netip.ParsePrefix(token)
		if err != nil {
			return "", false
		}
		return p.String(), true
	}
	addr, err := netip.ParseAddr(token)
	if err != nil {
		return "", false
	}
	return addr.String() + map[bool]string{true: "/32", false: "/128"}[addr.Is4()], true
}

func forkopPortTokens(values []string) (clean []string, skipped int) {
	for _, item := range values {
		for _, token := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' }) {
			loText, hiText, hasDash := strings.Cut(token, "-")
			if !hasDash {
				hiText = loText
			}
			lo, err1 := strconv.Atoi(loText)
			hi, err2 := strconv.Atoi(hiText)
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				skipped++
				continue
			}
			if lo == hi {
				clean = append(clean, strconv.Itoa(lo))
			} else {
				clean = append(clean, loText+"-"+hiText)
			}
		}
	}
	return clean, skipped
}

func forkopInterval(value string) string {
	value = strings.TrimSpace(value)
	if value == "auto" {
		return "auto"
	}
	if strings.HasSuffix(value, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(value, "d"))
		if err == nil && days >= 1 {
			return strconv.Itoa(days*24) + "h"
		}
	}
	if d, err := time.ParseDuration(value); err == nil && d >= time.Minute {
		return value
	}
	return "auto"
}

func forkopPatchUsable(text string) bool {
	text = strings.TrimSpace(text)
	if text == "" {
		return false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &obj) != nil || obj == nil {
		return false
	}
	_, hasType := obj["type"]
	_, hasDetour := obj["detour"]
	return !hasType && !hasDetour
}

func forkopValidRegexList(values []string) (valid []string, skipped int) {
	for _, pattern := range values {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || len(pattern) > 512 {
			if pattern != "" {
				skipped++
			}
			continue
		}
		if _, err := regexp.Compile(pattern); err != nil {
			skipped++
			continue
		}
		valid = append(valid, pattern)
	}
	return valid, skipped
}

func forkopValidRenameRules(values []string) (valid []string, skipped int) {
	for _, item := range values {
		pattern, _, ok := strings.Cut(item, "=>")
		if !ok || strings.TrimSpace(pattern) == "" {
			skipped++
			continue
		}
		if _, err := regexp.Compile(strings.TrimSpace(pattern)); err != nil {
			skipped++
			continue
		}
		valid = append(valid, item)
	}
	return valid, skipped
}

func forkopDNSURIRowType(raw string) (rowType string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if !strings.Contains(raw, "://") {
		return "udp", true
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" {
		return "", false
	}
	switch strings.ToLower(u.Scheme) {
	case "udp":
		return "udp", true
	case "tcp":
		return "tcp", true
	case "tls", "dot":
		return "dot", true
	case "https", "doh":
		return "doh", true
	}
	return "", false
}

// ConvertForkop converts Forkop 2.0 (and common 1.0.x section layouts) UCI settings into a
// Prohod format-2 package in memory. It never writes any file. Every simplification or
// skipped item is reported in notes so the preview can show it before the user applies.
func ConvertForkop(content []byte) (*uci.Package, []string, error) {
	if len(bytes.TrimSpace(content)) == 0 {
		return nil, nil, E.New("the source settings are empty")
	}
	in, err := uci.Parse(content)
	if err != nil {
		return nil, nil, E.Cause(err, "parse the source Forkop settings")
	}
	srcSettings := in.Section("settings")
	if srcSettings == nil || srcSettings.Type != "settings" {
		return nil, nil, E.New(`the source settings have no section "settings" of type settings`)
	}

	var notes []string
	out := &uci.Package{}
	settings := uci.NewSection("settings", "settings", false)
	settings.Set("config_version", Version)
	for _, key := range []string{"disable_quic", "log_level", "dns_rewrite_ttl", "exclude_ntp"} {
		if v := srcSettings.Get(key); v != "" {
			if key == "disable_quic" && v != "0" && v != "1" {
				continue
			}
			settings.Set(key, v)
		}
	}
	if boot := srcSettings.Get("bootstrap_dns_server"); boot != "" {
		if addr := strings.TrimSpace(boot); addr != "" {
			settings.Set("bootstrap_dns_server", addr)
		}
	}
	out.Sections = append(out.Sections, settings)
	names := newForkopNames()

	dnsAdded, skippedDNS := 0, 0
	for _, raw := range forkopList(srcSettings, "dns_server") {
		rowType, ok := forkopDNSURIRowType(raw)
		if !ok {
			if strings.TrimSpace(raw) != "" {
				skippedDNS++
			}
			continue
		}
		row := uci.NewSection("dns_server", names.next("dnsup", strconv.Itoa(dnsAdded+1)), false)
		row.Set("type", rowType)
		row.Set("server", strings.TrimSpace(raw))
		out.Sections = append(out.Sections, row)
		dnsAdded++
	}
	if skippedDNS > 0 {
		notes = append(notes, fmt.Sprintf("%d main DNS server URIs were skipped (supported: udp, tcp, tls/dot, https/doh; quic is not in this build)", skippedDNS))
	}

	var skippedCommunity []string
	skippedDestinationCount := 0
	skippedRuleSetCount := 0
	emptyRules := 0
	skippedFilterItems := 0

	setConditions := func(rule *uci.Section, src *uci.Section) {
		var communities []string
		for _, name := range forkopList(src, "community_lists") {
			if prohodCommunityNames[name] {
				communities = append(communities, name)
			} else {
				skippedCommunity = append(skippedCommunity, name)
			}
		}
		if len(communities) > 0 {
			rule.SetList("community_lists", communities)
		}

		var destLines []string
		destLines = append(destLines, forkopCleanLines(src.Get("destinations"))...)
		for _, item := range forkopList(src, "destinations") {
			destLines = append(destLines, forkopCleanLines(item)...)
		}
		var domains, subnets []string
		seenDest := map[string]bool{}
		for _, line := range destLines {
			for _, token := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if seenDest[token] {
					continue
				}
				seenDest[token] = true
				if d, ok := forkopDomainToken(token); ok {
					domains = append(domains, d)
					continue
				}
				if s, ok := forkopIPOrPrefix(token); ok {
					subnets = append(subnets, s)
					continue
				}
				skippedDestinationCount++
			}
		}
		if len(domains) > 0 {
			rule.Set("user_domain_list_type", "text")
			rule.Set("user_domains_text", strings.Join(domains, "\n"))
		}
		if len(subnets) > 0 {
			rule.Set("user_subnet_list_type", "text")
			rule.Set("user_subnets_text", strings.Join(subnets, "\n"))
		}

		ports, badPorts := forkopPortTokens(forkopList(src, "ports"))
		skippedDestinationCount += badPorts
		if len(ports) > 0 {
			rule.SetList("ports", ports)
		}
		var devices []string
		for _, item := range forkopList(src, "source_ip_cidr") {
			if p, ok := forkopIPOrPrefix(item); ok {
				devices = append(devices, p)
			} else {
				skippedDestinationCount++
			}
		}
		if len(devices) > 0 {
			rule.SetList("only_devices", devices)
		}
		var fullIPs []string
		for _, item := range forkopList(src, "fully_routed_ips") {
			if p, ok := forkopIPOrPrefix(item); ok {
				fullIPs = append(fullIPs, p)
			} else {
				skippedDestinationCount++
			}
		}
		if len(fullIPs) > 0 {
			rule.SetList("fully_routed_ips", fullIPs)
		}
		var remoteRules []string
		for _, ref := range forkopList(src, "rule_set") {
			lower := strings.ToLower(strings.TrimSpace(ref))
			if (strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "http://")) && (strings.HasSuffix(lower, ".srs") || strings.HasSuffix(lower, ".json")) {
				remoteRules = append(remoteRules, ref)
			} else if strings.TrimSpace(ref) != "" {
				skippedRuleSetCount++
			}
		}
		if len(remoteRules) > 0 {
			rule.SetList("remote_domain_lists", remoteRules)
		}
	}

	addMember := func(ruleName, role, sourceName string) {
		m := uci.NewSection("member", names.next("mem", ruleName+"_"+sourceName), false)
		m.Set("section", ruleName)
		m.Set("role", role)
		m.Set("source", sourceName)
		out.Sections = append(out.Sections, m)
	}

	ruleMap := map[string]string{} // old Forkop section name -> new Prohod rule section name
	dnsSources := []*uci.Section{}
	for _, src := range in.SectionsOfType("section") {
		origName := src.Name
		action := strings.ToLower(strings.TrimSpace(src.Get("action")))
		if action == "" {
			action = "connection"
		}
		enabled := src.Get("enabled") != "0"
		label := strings.TrimSpace(src.Get("label"))
		if label == "" {
			label = origName
		}

		if action == "dns" {
			dnsSources = append(dnsSources, src)
			continue
		}

		ruleName := names.next("rule", origName)
		ruleMap[origName] = ruleName
		rule := uci.NewSection("section", ruleName, false)
		rule.Set("label", label)
		if enabled {
			rule.Set("enabled", "1")
		} else {
			rule.Set("enabled", "0")
		}
		setConditions(rule, src)
		out.Sections = append(out.Sections, rule)

		serverCount := 0
		switch action {
		case "bypass", "direct", "exclusion":
			addMember(ruleName, "server", "direct")
			serverCount++
		case "block":
			addMember(ruleName, "server", "block")
			serverCount++
		case "connection", "proxy", "vpn", "urltest", "selector":
			var links []string
			for _, child := range in.SectionsOfType("connection_link") {
				if child.Get("section") == origName {
					if uri := strings.TrimSpace(child.Get("uri")); uri != "" {
						links = append(links, uri)
					}
				}
			}
			if len(links) > 0 {
				srcName := names.next("src", origName+"_links")
				s := uci.NewSection("source", srcName, false)
				s.Set("type", "links")
				s.SetList("link", links)
				out.Sections = append(out.Sections, s)
				addMember(ruleName, "server", srcName)
				serverCount += len(links)
			}
			for _, child := range in.SectionsOfType("subscription_url") {
				if child.Get("section") != origName {
					continue
				}
				u := strings.TrimSpace(child.Get("url"))
				if u == "" {
					continue
				}
				if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "/etc/prohod/") && !strings.HasPrefix(u, "/etc/subscriptions/") {
					notes = append(notes, fmt.Sprintf("section %s: local subscription %s skipped (Prohod reads local files only from /etc/prohod/ or /etc/subscriptions/)", origName, u))
					continue
				}
				srcName := names.next("src", origName+"_sub")
				s := uci.NewSection("source", srcName, false)
				s.Set("type", "subscription")
				s.Set("url", u)
				s.Set("update_interval", forkopInterval(child.Get("subscription_update_interval")))
				if headers := forkopList(child, "header"); len(headers) > 0 {
					s.SetList("header", headers)
				}
				inc, incBad := forkopValidRegexList(forkopList(child, "include_regex"))
				exc, excBad := forkopValidRegexList(forkopList(child, "exclude_regex"))
				ren, renBad := forkopValidRenameRules(forkopList(child, "override_rename"))
				skippedFilterItems += incBad + excBad + renBad
				if mode := child.Get("server_filter_mode"); (mode == "include" || mode == "exclude") && (mode != "include" || len(inc) > 0) {
					s.Set("filter_mode", mode)
				} else if mode == "include" && len(inc) == 0 {
					skippedFilterItems++
				}
				if len(inc) > 0 {
					s.SetList("include_regex", inc)
				}
				if len(exc) > 0 {
					s.SetList("exclude_regex", exc)
				}
				var excludeProtocols []string
				for _, p := range forkopList(child, "exclude_types") {
					if mapped, ok := prohodExcludeProtocols[strings.ToLower(strings.TrimSpace(p))]; ok {
						excludeProtocols = append(excludeProtocols, mapped)
					} else if strings.TrimSpace(p) != "" {
						skippedFilterItems++
					}
				}
				if len(excludeProtocols) > 0 {
					s.SetList("exclude_protocols", excludeProtocols)
				}
				if v := child.Get("override_prefix"); v != "" {
					s.Set("override_prefix", v)
				}
				if v := child.Get("override_suffix"); v != "" {
					s.Set("override_suffix", v)
				}
				if len(ren) > 0 {
					s.SetList("override_rename", ren)
				}
				if patch := strings.TrimSpace(child.Get("override_patch")); patch != "" {
					if forkopPatchUsable(patch) {
						s.Set("override_patch", patch)
					} else {
						notes = append(notes, fmt.Sprintf("section %s: subscription override_patch skipped (invalid JSON or sets type/detour, which Prohod forbids in patches)", origName))
					}
				}
				out.Sections = append(out.Sections, s)
				addMember(ruleName, "server", srcName)
				serverCount++
			}
			for _, child := range in.SectionsOfType("section_interface") {
				if child.Get("section") == origName {
					device := strings.TrimSpace(child.Get("name"))
					if device == "" {
						device = strings.TrimSpace(child.Get("interface"))
					}
					if device == "" {
						continue
					}
					srcName := names.next("src", origName+"_iface")
					s := uci.NewSection("source", srcName, false)
					s.Set("type", "interface")
					s.Set("interface", device)
					out.Sections = append(out.Sections, s)
					addMember(ruleName, "server", srcName)
					serverCount++
				}
			}
			if serverCount == 0 {
				emptyRules++
			}
		default:
			emptyRules++
			notes = append(notes, fmt.Sprintf("section %s: unknown Forkop action %q imported without server rows", origName, action))
		}
	}

	skippedDNSRules := 0
	for _, src := range dnsSources {
		origName := src.Name
		var domains []string
		for _, token := range strings.Fields(strings.Join(append([]string{src.Get("destinations")}, forkopList(src, "destinations")...), " ")) {
			if d, ok := forkopDomainToken(token); ok {
				domains = append(domains, d)
			}
		}
		var servers []string
		for _, srv := range forkopList(src, "dns_server") {
			srv = strings.TrimSpace(srv)
			if _, ok := forkopDNSURIRowType(srv); ok {
				servers = append(servers, srv)
			}
		}
		if len(domains) == 0 || len(servers) == 0 {
			skippedDNSRules++
			continue
		}
		dr := uci.NewSection("dns_rule", names.next("dns", origName), false)
		dr.Set("label", firstNonEmpty(strings.TrimSpace(src.Get("label")), origName))
		if src.Get("enabled") == "0" {
			dr.Set("enabled", "0")
		} else {
			dr.Set("enabled", "1")
		}
		dr.Set("user_domains_text", strings.Join(domains, "\n"))
		dr.SetList("dns_server", servers)
		if strategy := src.Get("dns_fallback_strategy"); strategy == "order" || strategy == "fastest" {
			dr.Set("dns_fallback_strategy", strategy)
		}
		if detour := strings.TrimSpace(src.Get("dns_detour_section")); detour != "" {
			if mapped, ok := ruleMap[detour]; ok {
				dr.Set("dns_detour_section", mapped)
				dr.Set("dns_detour_enabled", "1")
			} else {
				notes = append(notes, fmt.Sprintf("DNS rule %s: detour target %s was not a routable section and was left unset", origName, detour))
			}
		}
		out.Sections = append(out.Sections, dr)
	}

	if len(skippedCommunity) > 0 {
		sort.Strings(skippedCommunity)
		notes = append(notes, "community lists without an equivalent in Prohod's allow-domains set were skipped: "+strings.Join(slicesCompactStrings(skippedCommunity), ", "))
	}
	if skippedDestinationCount > 0 {
		notes = append(notes, fmt.Sprintf("%d invalid, keyword/regex or unsupported destination/port entries were skipped (review the imported rules)", skippedDestinationCount))
	}
	if skippedRuleSetCount > 0 {
		notes = append(notes, fmt.Sprintf("%d rule_set references were skipped (only http(s) .srs/.json domain rule sets are imported as remote domain lists)", skippedRuleSetCount))
	}
	if skippedFilterItems > 0 {
		notes = append(notes, fmt.Sprintf("%d invalid regex/prefix/filter items were skipped during import", skippedFilterItems))
	}
	if skippedDNSRules > 0 {
		notes = append(notes, fmt.Sprintf("%d DNS-only sections were skipped because they had no valid domains or supported DNS servers", skippedDNSRules))
	}
	if len(in.SectionsOfType("urltest")) > 0 {
		notes = append(notes, "Forkop URLTest groups were mapped to Prohod automatic server choice (fastest); group-specific filters can be set on the Sources/Rules tabs")
	}
	if len(in.SectionsOfType("fallback_group")) > 0 || len(in.SectionsOfType("fallback_level")) > 0 {
		notes = append(notes, "Forkop priority Fallback groups were not converted one-to-one: review Prohod member and fallback rows on the Rules tab")
	}
	if emptyRules > 0 {
		notes = append(notes, fmt.Sprintf("%d imported routing rules received no usable server sources and need servers assigned on the Rules tab", emptyRules))
	}
	if len(in.SectionsOfType("server")) > 0 {
		notes = append(notes, fmt.Sprintf("%d Forkop VPN server sections were NOT imported automatically (incompatible server credential/TLS schema): recreate them on the VPN tab", len(in.SectionsOfType("server"))))
	}

	roundTrip, err := uci.Parse(out.Format())
	if err != nil {
		return nil, nil, E.Cause(err, "format the converted Prohod settings")
	}
	return roundTrip, notes, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func slicesCompactStrings(sorted []string) []string {
	if len(sorted) == 0 {
		return nil
	}
	out := sorted[:1]
	for _, s := range sorted[1:] {
		if s != out[len(out)-1] {
			out = append(out, s)
		}
	}
	return out
}
