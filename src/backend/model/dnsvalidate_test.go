package model

import (
	"strings"
	"testing"

	"github.com/prohod/prohod/src/backend/uci"
)

func loadUCIText(t *testing.T, text string) (*Config, error) {
	t.Helper()
	parsed, err := uci.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return Load(parsed)
}

func TestBootstrapDNSListLoading(t *testing.T) {
	single, err := loadUCIText(t, "config settings 'settings'\n\toption bootstrap_dns_server '1.1.1.1'\n")
	if err != nil {
		t.Fatal(err)
	}
	if single.Settings.BootstrapDNSServer != "1.1.1.1" || len(single.Settings.BootstrapDNSServers) != 1 {
		t.Fatalf("single bootstrap: %+v", single.Settings.BootstrapDNSServers)
	}

	multi, err := loadUCIText(t, "config settings 'settings'\n\tlist bootstrap_dns_server '1.1.1.1'\n\tlist bootstrap_dns_server '9.9.9.9:5353'\n")
	if err != nil {
		t.Fatal(err)
	}
	if multi.Settings.BootstrapDNSServer != "1.1.1.1" || len(multi.Settings.BootstrapDNSServers) != 2 {
		t.Fatalf("multi bootstrap: %+v", multi.Settings.BootstrapDNSServers)
	}

	legacyFallback, err := loadUCIText(t, "config settings 'settings'\n\toption dns_type 'udp'\n\toption dns_server 'udp://1.1.1.1:5353'\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyFallback.Settings.DNSUpstreams) != 1 || !legacyFallback.Settings.DNSUpstreams[0].Legacy {
		t.Fatalf("legacy DNSUpstream should be marked Legacy: %+v", legacyFallback.Settings.DNSUpstreams)
	}
	rowParsed, err := loadUCIText(t, "config settings 'settings'\nconfig dns_server\n\toption type 'doh'\n\toption server 'https://dns.example:8443/dns-query'\n")
	if err != nil {
		t.Fatal(err)
	}
	if rowParsed.Settings.DNSUpstreams[0].Legacy {
		t.Fatal("dns_server row must not be Legacy")
	}
}

func TestValidateDNSModelErrors(t *testing.T) {
	for _, test := range []struct {
		name string
		text string
		want string
	}{
		{name: "detour missing section", text: "config settings 'settings'\n\toption dns_detour_enabled '1'\n\toption dns_detour_section 'nope'\n", want: "not a route section"},
		{name: "detour empty section", text: "config settings 'settings'\n\toption dns_detour_enabled '1'\n", want: "no target section"},
		{name: "detour disabled section", text: "config settings 'settings'\n\toption dns_detour_enabled '1'\n\toption dns_detour_section 'proxy'\n\nconfig source 'src1'\n\toption type 'links'\n\tlist link 'socks5://203.0.113.15:1080#s'\nconfig section 'proxy'\n\toption enabled '0'\nconfig member\n\toption section 'proxy'\n\toption source 'src1'\n", want: "disabled"},
		{name: "detour non route target", text: "config settings 'settings'\n\toption dns_detour_section 'settings'\n\toption dns_detour_enabled '1'\n", want: "not a route section"},
		{name: "unmatched loop dnsmasq", text: "config settings 'settings'\n\toption unmatched_dns_mode 'dnsmasq'\n", want: "loop"},
		{name: "unmatched bad value", text: "config settings 'settings'\n\toption unmatched_dns_mode 'bogus'\n", want: "unmatched_dns_mode"},
		{name: "five bootstraps", text: "config settings 'settings'\n\tlist bootstrap_dns_server '1.1.1.1'\n\tlist bootstrap_dns_server '2.2.2.2'\n\tlist bootstrap_dns_server '3.3.3.3'\n\tlist bootstrap_dns_server '4.4.4.4'\n\tlist bootstrap_dns_server '5.5.5.5'\n", want: "at most 4"},
		{name: "multi bootstrap name", text: "config settings 'settings'\n\tlist bootstrap_dns_server '1.1.1.1'\n\tlist bootstrap_dns_server 'dns.example'\n", want: "IP literal"},
		{name: "static hosts bad", text: "config settings 'settings'\n\toption static_hosts_text 'example.com'\n", want: "static_hosts_text"},
		{name: "dnsrule no domains", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\tlist dns_server '1.1.1.1'\n", want: "has no domains"},
		{name: "dnsrule no servers", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\toption user_domains_text 'example.com'\n", want: "1 to 4 dns_server"},
		{name: "dnsrule too many servers", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\toption user_domains_text 'example.com'\n\tlist dns_server '1.1.1.1'\n\tlist dns_server '1.1.1.2'\n\tlist dns_server '1.1.1.3'\n\tlist dns_server '1.1.1.4'\n\tlist dns_server '1.1.1.5'\n", want: "1 to 4 dns_server"},
		{name: "dnsrule quic uri", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\toption user_domains_text 'example.com'\n\tlist dns_server 'quic://1.1.1.1'\n", want: "QUIC DNS"},
		{name: "dnsrule bad strategy", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\toption user_domains_text 'example.com'\n\tlist dns_server '1.1.1.1'\n\toption dns_fallback_strategy 'parallel'\n", want: "dns_fallback_strategy"},
		{name: "dnsrule only devices refused", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\tlist only_devices '192.168.1.0/24'\n", want: "only_devices"},
		{name: "dnsrule self detour", text: "config settings 'settings'\nconfig dns_rule 'r1'\n\toption user_domains_text 'example.com'\n\tlist dns_server '1.1.1.1'\n\toption dns_detour_enabled '1'\n\toption dns_detour_section 'r1'\n", want: "refers to itself"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := loadUCIText(t, test.text)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load err = %v, want containing %q", err, test.want)
			}
		})
	}

	// a disabled dns_rule is skipped by validation and produces zero output
	disabled, err := loadUCIText(t, "config settings 'settings'\nconfig dns_rule 'r1'\n\toption enabled '0'\n")
	if err != nil {
		t.Fatalf("disabled empty dns_rule must pass Load: %v", err)
	}
	if len(disabled.DNSRules) != 1 || disabled.DNSRules[0].Enabled {
		t.Fatalf("unexpected DNSRules: %+v", disabled.DNSRules)
	}
}
