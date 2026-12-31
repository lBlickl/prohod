//go:build with_quic && with_utls && with_clash_api

package plan_test

import (
	"path/filepath"
	"testing"

	"github.com/prohod/prohod/src/backend/engine"
	"github.com/prohod/prohod/src/backend/model"
	"github.com/prohod/prohod/src/backend/plan"
	"github.com/prohod/prohod/src/backend/render"
	"github.com/prohod/prohod/src/backend/uci"
	"github.com/stretchr/testify/require"
)

// The configurations with the new DNS options must be ones sing-box itself builds
// (render.Check runs box.New as on a start, without listening or dialing).
func TestNewDNSOptionsPassEngineCheck(t *testing.T) {
	for name, text := range map[string]string{
		"uri schemes and custom ports": `
config dns_server
	option type 'udp'
	option server 'udp://1.1.1.1:5353'
config dns_server
	option type 'udp'
	option server 'tcp://9.9.9.9:5353'
config dns_server
	option type 'doh'
	option server 'tls://dns.example:8853'
config dns_server
	option type 'doh'
	option server 'https://dns.example:8443/dns-query'
config dns_server
	option type 'udp'
	option server 'udp://[2001:4860:4860::8888]:5353'
`,
		"detour bootstrap static hosts and dns rules": `
config settings 'settings'
config dns_server
	option type 'doh'
	option server 'https://doh.example/dns-query'
config dns_server
	option type 'udp'
	option server '1.1.1.1'
config dns_rule 'first'
	list user_domains 'dnsrule.example'
	option user_domains_text '.sub.example.net'
	list dns_server 'udp://9.9.9.9:53'
	list dns_server 'https://dns.google/dns-query'
	option dns_fallback_strategy 'order'
	option dns_detour_enabled '1'
	option dns_detour_section 'sec1'
config dns_rule 'single'
	list dns_server 'tcp://1.0.0.1:53'
	option user_domains_text 'single.example'
`,
		"global detour fastest and direct unmatched": `
config dns_server
	option type 'doh'
	option server 'tls://dns.example'
config dns_server
	option type 'udp'
	option server 'udp://1.1.1.1:53'
`,
	} {
		t.Run(name, func(t *testing.T) {
			full := text
			switch name {
			case "uri schemes and custom ports":
				full = "config settings 'settings'\n" + text
			case "detour bootstrap static hosts and dns rules":
				full = `config settings 'settings'
	option static_hosts_text '192.168.1.20 static1.example static2.example
static3.example 2001:db8::20'
` + text[len("config settings 'settings'\n"):]
			case "global detour fastest and direct unmatched":
				full = `config settings 'settings'
	option unmatched_dns_mode 'direct'
` + text
			}
			// section target for detours
			full += `
config source 'src1'
	option type 'links'
	list link 'socks5://203.0.113.15:1080#s'
config section 'sec1'
config member
	option section 'sec1'
	option source 'src1'
`
			parsed, err := uci.Parse([]byte(full))
			require.NoError(t, err)
			cfg, err := model.Load(parsed)
			require.NoError(t, err)

			for _, mode := range []string{"none", "global detour"} {
				if mode == "global detour" {
					cfg.Settings.DNSDetourEnabled = true
					cfg.Settings.DNSDetourSection = "sec1"
				} else {
					cfg.Settings.DNSDetourEnabled = false
				}
				root := t.TempDir()
				result, err := plan.Build(cfg, plan.Facts{}, plan.Options{DecodeLink: engine.DecodeLink, RuleSetDir: filepath.Join(root, "rulesets")})
				require.NoError(t, err)
				for _, path := range result.FileOrder {
					require.NoError(t, render.WriteFile(path, result.Files[path]))
				}
				_, err = render.Check(result.Config, result.Links)
				require.NoError(t, err)
			}
		})
	}
}
