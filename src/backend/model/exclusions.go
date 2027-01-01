package model

import "strings"

// ExcludesServer tells whether the source leaves the server out by exclude_servers: an item
// names it by exact name (letters of any case, spaces inside stay), by its address alone, by
// address:port (IPv6 with or without brackets), or by the whole link. Part of a name or an
// address is not enough.
func (s *Source) ExcludesServer(name, host, port, link string) bool {
	if s == nil || len(s.ExcludeServers) == 0 {
		return false
	}
	name = strings.TrimSpace(name)
	link = strings.TrimSpace(link)
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.Trim(host, "[]")
	port = strings.TrimSpace(port)
	for _, item := range s.ExcludeServers {
		ex := strings.TrimSpace(item)
		if ex == "" {
			continue
		}
		if name != "" && strings.EqualFold(ex, name) {
			return true
		}
		if link != "" && ex == link {
			return true
		}
		if host != "" && (strings.EqualFold(ex, host) || strings.EqualFold(strings.Trim(ex, "[]"), host)) {
			return true
		}
		if host != "" && port != "" &&
			(strings.EqualFold(ex, host+":"+port) || strings.EqualFold(ex, "["+host+"]:"+port)) {
			return true
		}
	}
	return false
}

// ExcludesServerName tells whether exclude_servers names the server by name alone.
func (s *Source) ExcludesServerName(name string) bool {
	return s.ExcludesServer(name, "", "", "")
}
