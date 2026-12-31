package model

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

const (
	// MaxStaticHostLines is the largest number of non-comment lines of static_hosts_text.
	MaxStaticHostLines = 1000
	// MaxStaticHostDomainsPerLine caps one line of static_hosts_text.
	MaxStaticHostDomainsPerLine = 32
	// MaxStaticHostDomains caps the distinct names of static_hosts_text.
	MaxStaticHostDomains = 4000
)

// StaticHosts are static_hosts_text read: the names in sorted order and the IP addresses
// of each name (each once, in the order first written).
type StaticHosts struct {
	Domains    []string
	Predefined map[string][]string
}

// ParseStaticHosts reads static_hosts_text, one entry a line: the standard /etc/hosts
// form "IP domain [domain...]" or the friendly "domain ip [ip...]". '#' starts a comment
// and blank lines are skipped. IP tokens are told by netip.ParseAddr before anything is
// taken for a name.
func ParseStaticHosts(text string) (*StaticHosts, error) {
	result := &StaticHosts{Predefined: make(map[string][]string)}
	entries := 0
	for lineNumber, rawLine := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line, _, _ := strings.Cut(rawLine, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		entries++
		if entries > MaxStaticHostLines {
			return nil, fmt.Errorf("static hosts have more than %d lines", MaxStaticHostLines)
		}
		isIP := func(token string) (string, bool) {
			addr, err := netip.ParseAddr(token)
			if err != nil || addr.Zone() != "" {
				return "", false
			}
			return addr.Unmap().String(), true
		}
		cleanName := func(token string) (string, error) {
			if strings.Contains(token, "*") {
				return "", fmt.Errorf("line %d: wildcard %q is not a static host name (static hosts match exact names)", lineNumber+1, token)
			}
			if _, ok := isIP(token); ok {
				return "", fmt.Errorf("line %d: %q is an IP address, not a domain name", lineNumber+1, token)
			}
			name := strings.TrimPrefix(CleanDomain(token), ".")
			if !IsDomainSuffix(name) {
				return "", fmt.Errorf("line %d: %q is not a valid domain name", lineNumber+1, token)
			}
			return name, nil
		}

		var names []string
		var ips []string
		if firstIP, ok := isIP(fields[0]); ok {
			ips = append(ips, firstIP)
			for _, token := range fields[1:] {
				name, err := cleanName(token)
				if err != nil {
					return nil, err
				}
				names = append(names, name)
			}
		} else {
			name, err := cleanName(fields[0])
			if err != nil {
				return nil, err
			}
			names = append(names, name)
			for _, token := range fields[1:] {
				ip, ok := isIP(token)
				if !ok {
					return nil, fmt.Errorf("line %d: %q is not an IP address", lineNumber+1, token)
				}
				ips = append(ips, ip)
			}
		}
		if len(names) == 0 || len(ips) == 0 {
			return nil, fmt.Errorf("line %d: a static host needs both an IP address and at least one domain name", lineNumber+1)
		}
		if len(names) > MaxStaticHostDomainsPerLine {
			return nil, fmt.Errorf("line %d: more than %d domain names on one line", lineNumber+1, MaxStaticHostDomainsPerLine)
		}
		for _, name := range names {
			list := result.Predefined[name]
			for _, ip := range ips {
				if !containsString(list, ip) {
					list = append(list, ip)
				}
			}
			if _, existed := result.Predefined[name]; !existed {
				if len(result.Predefined) >= MaxStaticHostDomains {
					return nil, fmt.Errorf("static hosts have more than %d domain names", MaxStaticHostDomains)
				}
				result.Domains = append(result.Domains, name)
			}
			result.Predefined[name] = list
		}
	}
	if len(result.Predefined) == 0 {
		return nil, errors.New("static hosts are empty")
	}
	sort.Strings(result.Domains)
	return result, nil
}

func containsString(list []string, item string) bool {
	for _, entry := range list {
		if entry == item {
			return true
		}
	}
	return false
}
