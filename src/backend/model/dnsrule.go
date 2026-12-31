package model

import "strings"

// DNSRule is a "config dns_rule" block: names whose DNS questions go to the DNS servers
// given for them, without a route rule of their own and without FakeIP. Name is the UCI
// section name (the identity of its tags); Label is what the page shows.
type DNSRule struct {
	Name    string
	Label   string
	Enabled bool

	// UserDomains are the items of the "user_domains" list, UserDomainsText the lines of
	// "user_domains_text"; both are read, as in a section.
	UserDomains     []string
	UserDomainsText string

	// DNSServers are the items of the "dns_server" list (URI strings or host[:port]).
	DNSServers []string
	// DNSFallbackStrategy is how several servers are asked: order (default) or fastest.
	DNSFallbackStrategy string

	DNSDetourEnabled bool
	DNSDetourSection string
}

// Servers are the non-empty DNS server URI strings of the rule (list items or words of a
// single option).
func (r DNSRule) Servers() []string {
	var result []string
	for _, field := range strings.Fields(strings.Join(r.DNSServers, " ")) {
		if field != "" {
			result = append(result, field)
		}
	}
	return result
}

// Domains are the cleaned domain suffixes of the rule, in order and each once: comments
// after //, commas and line ends separate items, as in a rule's user domain list.
func (r DNSRule) Domains() []string {
	var items []string
	for _, item := range r.UserDomains {
		items = append(items, item)
	}
	if r.UserDomainsText != "" {
		items = append(items, r.UserDomainsText)
	}
	return DNSDomainItems(strings.Join(items, "\n"))
}

// DNSDomainItems cleans a domain list text the way parseItems of the rule lists does
// (comments from // to the end of a line, items separated by commas, spaces and line
// ends), with CleanDomain and IsDomainSuffix. Leading dots of suffixes are removed
// (".example.com" and "example.com" are one suffix for sing-box's domain_suffix).
func DNSDomainItems(text string) []string {
	var result []string
	for _, line := range strings.Split(text, "\n") {
		for from := 0; ; {
			comment := strings.Index(line[from:], "//")
			if comment < 0 {
				break
			}
			if comment += from; comment == 0 || line[comment-1] != ':' {
				line = line[:comment]
				break
			}
			from = comment + len("//")
		}
		for _, item := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' }) {
			cleaned := strings.TrimPrefix(CleanDomain(item), ".")
			if cleaned == "" || !IsDomainSuffix(cleaned) || IsLiteralIP(cleaned) {
				continue
			}
			if !containsString(result, cleaned) {
				result = append(result, cleaned)
			}
		}
	}
	return result
}
