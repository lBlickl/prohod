package model

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// DNSServerAddress is a parsed DNS server setting: the sing-box DNS transport type
// ("udp", "tcp", "tls" or "https"), the host without brackets or port, the port (the
// standard one when none was written), and the path of a DoH server ("/..." or "").
type DNSServerAddress struct {
	Transport string
	Host      string
	Port      int
	Path      string
}

// ParseDNSServer reads a DNS server setting: a URI with a scheme (udp, tcp, tls or dot,
// https or doh) or a plain "host[:port][/path]". defaultType gives the transport of an
// address without a scheme: the "type" of a dns_server row ("udp", "tcp", "dot", "doh",
// or the transport names themselves) or "udp" for bare URIs. Userinfo, fragments,
// query strings and QUIC schemes are refused with an error rather than silently dropped.
func ParseDNSServer(raw string, defaultType string) (DNSServerAddress, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return DNSServerAddress{}, errors.New("a DNS server address is empty")
	}
	if strings.Contains(text, "#") {
		return DNSServerAddress{}, errors.New("a DNS server address must not contain a fragment (#...)")
	}
	if strings.Contains(text, "@") {
		return DNSServerAddress{}, errors.New("userinfo (user:password@) is not allowed in a DNS server address")
	}
	for _, r := range text {
		if r <= ' ' || r == 0x7f {
			return DNSServerAddress{}, errors.New("a DNS server address must not contain spaces or control characters")
		}
	}

	transport := ""
	defaultPort := 0
	rest := text
	scheme, after, hasScheme := strings.Cut(text, "://")
	if hasScheme {
		switch strings.ToLower(scheme) {
		case "udp":
			transport, defaultPort = "udp", 53
		case "tcp":
			transport, defaultPort = "tcp", 53
		case "tls", "dot":
			transport, defaultPort = "tls", 853
		case "https", "doh":
			transport, defaultPort = "https", 443
		case "quic", "h3", "http3":
			return DNSServerAddress{}, fmt.Errorf("QUIC DNS scheme %q is not supported: QUIC DNS transports are not included in this build (podkop_slim)", strings.ToLower(scheme))
		default:
			return DNSServerAddress{}, fmt.Errorf("unsupported DNS server scheme %q:// (supported: udp, tcp, tls, https)", scheme)
		}
		rest = after
	} else {
		switch defaultType {
		case "udp", "":
			transport, defaultPort = "udp", 53
		case "tcp":
			transport, defaultPort = "tcp", 53
		case "dot", "tls":
			transport, defaultPort = "tls", 853
		case "doh", "https":
			transport, defaultPort = "https", 443
		default:
			return DNSServerAddress{}, fmt.Errorf("unsupported DNS server type %q", defaultType)
		}
	}

	authority := rest
	path := ""
	if slash := strings.IndexByte(authority, '/'); slash >= 0 {
		path = authority[slash:]
		authority = authority[:slash]
	}
	if strings.Contains(path, "?") {
		if transport == "https" {
			return DNSServerAddress{}, errors.New("DoH URL query parameters are not supported by sing-box (the https DNS server has only a path option): use the path without a query")
		}
		return DNSServerAddress{}, errors.New("a query string is not supported in a DNS server address")
	}
	if path != "" && transport != "https" {
		return DNSServerAddress{}, errors.New("a path (/...) is only supported for DoH (https://) DNS servers")
	}

	host := ""
	portText := ""
	hasPort := false
	switch {
	case strings.HasPrefix(authority, "["):
		end := strings.IndexByte(authority, ']')
		if end < 0 {
			return DNSServerAddress{}, errors.New("an IPv6 address in brackets has no closing ']'")
		}
		host = authority[1:end]
		addr, err := netip.ParseAddr(host)
		if err != nil || !addr.Is6() {
			return DNSServerAddress{}, fmt.Errorf("brackets must hold an IPv6 address, got [%s]", host)
		}
		afterBracket := authority[end+1:]
		if afterBracket != "" {
			if !strings.HasPrefix(afterBracket, ":") {
				return DNSServerAddress{}, fmt.Errorf("unexpected text %q after the closing ']' of an IPv6 address", afterBracket)
			}
			portText = afterBracket[1:]
			hasPort = true
		}
	default:
		colons := strings.Count(authority, ":")
		switch {
		case colons == 0:
			host = authority
		case colons == 1:
			host, portText, _ = strings.Cut(authority, ":")
			hasPort = true
		default:
			addr, err := netip.ParseAddr(authority)
			if err != nil || !addr.Is6() {
				return DNSServerAddress{}, errors.New("an IPv6 address with a port must be written in brackets ([2001:db8::1]:853)")
			}
			host = authority
		}
	}
	if host == "" {
		return DNSServerAddress{}, errors.New("a DNS server address has no host")
	}
	if _, err := netip.ParseAddr(host); err != nil {
		if strings.Contains(host, "%") {
			return DNSServerAddress{}, errors.New("an IPv6 zone (%interface) is not supported in a DNS server address")
		}
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
				return DNSServerAddress{}, fmt.Errorf("invalid character %q in DNS server host %q", r, host)
			}
		}
	}

	port := defaultPort
	if hasPort {
		if portText == "" {
			return DNSServerAddress{}, fmt.Errorf("the port of the DNS server %s is not a number", text)
		}
		for index := 0; index < len(portText); index++ {
			if portText[index] < '0' || portText[index] > '9' {
				return DNSServerAddress{}, fmt.Errorf("the port of the DNS server %s is not a number", text)
			}
		}
		number, err := strconv.Atoi(portText)
		if err != nil || number < 1 || number > 65535 {
			return DNSServerAddress{}, fmt.Errorf("the port of the DNS server %s is not a number from 1 to 65535", text)
		}
		port = number
	}
	return DNSServerAddress{Transport: transport, Host: host, Port: port, Path: path}, nil
}

// ParseBootstrapDNS reads one bootstrap DNS server: a literal IPv4 or IPv6 address (in
// brackets for IPv6, or a plain udp:// URI) with an optional port (53 by default). A name
// is refused: nobody could resolve the name before bootstrap exists.
func ParseBootstrapDNS(raw string) (host string, port int, err error) {
	parsed, err := ParseDNSServer(raw, "udp")
	if err != nil {
		return "", 0, err
	}
	if parsed.Transport != "udp" {
		return "", 0, fmt.Errorf("a bootstrap DNS server must be plain DNS to an IP literal (udp), got %s transport", parsed.Transport)
	}
	addr, err := netip.ParseAddr(parsed.Host)
	if err != nil || addr.Zone() != "" {
		return "", 0, fmt.Errorf("bootstrap DNS server %q must be an IP literal (an IP address, not a name)", raw)
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", 0, fmt.Errorf("bootstrap DNS server %q is a loopback, unspecified or multicast address: that loops queries back to the router", raw)
	}
	return parsed.Host, parsed.Port, nil
}

// IsLiteralIP tells whether host is an IP address (IPv4, IPv6 or IPv4-in-IPv6).
func IsLiteralIP(host string) bool {
	_, err := netip.ParseAddr(host)
	return err == nil
}
