package model

import (
	"errors"
	"fmt"
	"strings"
)

// MaxBootstrapDNSServers is the most bootstrap servers bootstrap_dns_server may name.
const MaxBootstrapDNSServers = 4

// The values of "unmatched_dns_mode" (Settings.UnmatchedDNSMode).
const (
	DNSUnmatchedProhod = "prohod"
	DNSUnmatchedDirect = "direct"
)

// BootstrapLasts are the bootstrap entries as configured: the items of the list (or the
// single option), or nil when the option is not set. A single BootstrapDNSServer field
// set by hand without BootstrapDNSServers is read too.
func (s *Settings) BootstrapLasts() []string {
	if len(s.BootstrapDNSServers) > 0 {
		return s.BootstrapDNSServers
	}
	if s.BootstrapDNSServer != "" {
		return []string{s.BootstrapDNSServer}
	}
	return nil
}

// ValidateDNS checks the DNS options added after the format-2 settings: global detour,
// unmatched DNS mode, multiple bootstrap servers, static hosts and dns_rule blocks.
// Default values pass and leave everything as it was.
func (c *Config) ValidateDNS() error {
	settings := &c.Settings
	if settings.DNSDetourEnabled {
		if err := c.ValidateDNSDetourTarget(settings.DNSDetourSection, ""); err != nil {
			return fmt.Errorf("dns_detour_section: %w", err)
		}
	}
	switch settings.UnmatchedDNSMode {
	case "", DNSUnmatchedProhod, DNSUnmatchedDirect:
	default:
		if settings.UnmatchedDNSMode == "router" || settings.UnmatchedDNSMode == "dnsmasq" || settings.UnmatchedDNSMode == "local" {
			return fmt.Errorf("unmatched_dns_mode %q is not allowed: pointing prohod's DNS back to the router's dnsmasq loops queries (dnsmasq forwards them to prohod); use %q or %q",
				settings.UnmatchedDNSMode, DNSUnmatchedProhod, DNSUnmatchedDirect)
		}
		return fmt.Errorf("unmatched_dns_mode %q is not one of %q, %q", settings.UnmatchedDNSMode, DNSUnmatchedProhod, DNSUnmatchedDirect)
	}
	lasts := settings.BootstrapLasts()
	if len(lasts) > MaxBootstrapDNSServers {
		return fmt.Errorf("bootstrap_dns_server lists %d servers: at most %d are supported", len(lasts), MaxBootstrapDNSServers)
	}
	if len(lasts) > 1 {
		for _, item := range lasts {
			if _, _, err := ParseBootstrapDNS(item); err != nil {
				return fmt.Errorf("bootstrap_dns_server: %w", err)
			}
		}
	}
	if strings.TrimSpace(settings.StaticHostsText) != "" {
		if _, err := ParseStaticHosts(settings.StaticHostsText); err != nil {
			return fmt.Errorf("static_hosts_text: %w", err)
		}
	}

	seenNames := make(map[string]bool, len(c.DNSRules))
	for index := range c.DNSRules {
		rule := &c.DNSRules[index]
		if rule.Name == "" {
			return errors.New("a dns_rule section has no name")
		}
		if seenNames[rule.Name] {
			return fmt.Errorf("dns_rule section name %q is used more than once", rule.Name)
		}
		seenNames[rule.Name] = true
		if !rule.Enabled {
			continue
		}
		label := rule.Name
		if rule.Label != "" {
			label = rule.Label + " (" + rule.Name + ")"
		}
		if len(rule.Domains()) == 0 {
			return fmt.Errorf("dns_rule %s has no domains: give user_domains or user_domains_text (or turn the rule off)", label)
		}
		servers := rule.Servers()
		if len(servers) == 0 || len(servers) > 4 {
			return fmt.Errorf("dns_rule %s must list 1 to 4 dns_server addresses (got %d)", label, len(servers))
		}
		for _, server := range servers {
			if _, err := ParseDNSServer(server, "udp"); err != nil {
				return fmt.Errorf("dns_rule %s dns_server %q: %w", label, server, err)
			}
		}
		switch rule.DNSFallbackStrategy {
		case "", DNSModeOrder, DNSModeFastest:
		default:
			return fmt.Errorf("dns_rule %s dns_fallback_strategy %q is not %q or %q", label, rule.DNSFallbackStrategy, DNSModeOrder, DNSModeFastest)
		}
		if rule.DNSDetourEnabled {
			if err := c.ValidateDNSDetourTarget(rule.DNSDetourSection, rule.Name); err != nil {
				return fmt.Errorf("dns_rule %s dns_detour_section: %w", label, err)
			}
		}
	}
	return nil
}

// ValidateDNSDetourTarget checks that sectionName names an enabled route section that
// has a server selector outbound of its own (not a direct/block/empty rule, not a source
// or settings section, and not selfName when given).
func (c *Config) ValidateDNSDetourTarget(sectionName string, selfName string) error {
	sectionName = strings.TrimSpace(sectionName)
	if sectionName == "" {
		return errors.New("no target section is given (name a route section of the settings)")
	}
	if selfName != "" && sectionName == selfName {
		return fmt.Errorf("section %q refers to itself", sectionName)
	}
	section := c.Section(sectionName)
	if section == nil {
		return fmt.Errorf("section %q is not a route section (config section) of the settings", sectionName)
	}
	if !section.Enabled {
		return fmt.Errorf("route section %q is disabled", sectionName)
	}
	if c.Exit(section) != ExitServers {
		return fmt.Errorf("route section %q has no server selector outbound (it is direct, block or has no filled server)", sectionName)
	}
	return nil
}
