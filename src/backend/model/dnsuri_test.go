package model

import (
	"strings"
	"testing"
)

func TestParseDNSServer(t *testing.T) {
	for _, test := range []struct {
		name        string
		raw         string
		defaultType string
		want        DNSServerAddress
		wantErr     string
	}{
		{name: "bare ipv4 default", raw: "1.1.1.1", defaultType: "udp", want: DNSServerAddress{Transport: "udp", Host: "1.1.1.1", Port: 53}},
		{name: "bare ipv4 doh default", raw: "1.1.1.1", defaultType: "doh", want: DNSServerAddress{Transport: "https", Host: "1.1.1.1", Port: 443}},
		{name: "udp custom port uri", raw: "udp://1.1.1.1:5353", defaultType: "doh", want: DNSServerAddress{Transport: "udp", Host: "1.1.1.1", Port: 5353}},
		{name: "tcp uri", raw: "tcp://9.9.9.9:5353", defaultType: "udp", want: DNSServerAddress{Transport: "tcp", Host: "9.9.9.9", Port: 5353}},
		{name: "tcp row type", raw: "9.9.9.9:53", defaultType: "tcp", want: DNSServerAddress{Transport: "tcp", Host: "9.9.9.9", Port: 53}},
		{name: "tls uri custom port", raw: "tls://dns.example:8853", defaultType: "udp", want: DNSServerAddress{Transport: "tls", Host: "dns.example", Port: 8853}},
		{name: "dot alias scheme", raw: "dot://dns.example", defaultType: "udp", want: DNSServerAddress{Transport: "tls", Host: "dns.example", Port: 853}},
		{name: "https custom port and path", raw: "https://dns.example:8443/dns-query", defaultType: "udp", want: DNSServerAddress{Transport: "https", Host: "dns.example", Port: 8443, Path: "/dns-query"}},
		{name: "https path no port", raw: "https://dns.example/dns-query", defaultType: "udp", want: DNSServerAddress{Transport: "https", Host: "dns.example", Port: 443, Path: "/dns-query"}},
		{name: "ipv6 brackets port", raw: "udp://[2001:4860:4860::8888]:5353", defaultType: "doh", want: DNSServerAddress{Transport: "udp", Host: "2001:4860:4860::8888", Port: 5353}},
		{name: "ipv6 brackets no port", raw: "[2001:4860:4860::8888]", defaultType: "dot", want: DNSServerAddress{Transport: "tls", Host: "2001:4860:4860::8888", Port: 853}},
		{name: "ipv6 bare", raw: "2001:4860:4860::8888", defaultType: "udp", want: DNSServerAddress{Transport: "udp", Host: "2001:4860:4860::8888", Port: 53}},
		{name: "ipv6 doh uri", raw: "https://[2a10:50c0::ad1:ff]:443/dns-query", defaultType: "udp", want: DNSServerAddress{Transport: "https", Host: "2a10:50c0::ad1:ff", Port: 443, Path: "/dns-query"}},
		{name: "legacy dot type without scheme", raw: "dns.example:853", defaultType: "dot", want: DNSServerAddress{Transport: "tls", Host: "dns.example", Port: 853}},
		{name: "quic rejected", raw: "quic://dns.example:853", defaultType: "udp", wantErr: "QUIC DNS"},
		{name: "h3 rejected", raw: "h3://dns.example", defaultType: "udp", wantErr: "QUIC DNS"},
		{name: "unknown scheme", raw: "ftp://1.2.3.4", defaultType: "udp", wantErr: "unsupported DNS server scheme"},
		{name: "userinfo rejected", raw: "https://user:pw@dns.example/dns-query", defaultType: "doh", wantErr: "userinfo"},
		{name: "bare userinfo rejected", raw: "user@1.2.3.4", defaultType: "udp", wantErr: "userinfo"},
		{name: "fragment rejected", raw: "https://dns.example/dns-query#frag", defaultType: "doh", wantErr: "fragment"},
		{name: "doh query rejected", raw: "https://dns.example/dns-query?foo=bar", defaultType: "doh", wantErr: "query parameters"},
		{name: "port zero", raw: "1.1.1.1:0", defaultType: "udp", wantErr: "not a number from 1 to 65535"},
		{name: "port too large", raw: "1.1.1.1:65536", defaultType: "udp", wantErr: "not a number from 1 to 65535"},
		{name: "port non numeric", raw: "1.1.1.1:dns", defaultType: "udp", wantErr: "is not a number"},
		{name: "port empty after colon", raw: "1.1.1.1:", defaultType: "udp", wantErr: "is not a number"},
		{name: "path on udp rejected", raw: "udp://1.1.1.1/dns-query", defaultType: "udp", wantErr: "only supported for DoH"},
		{name: "empty", raw: "  ", defaultType: "udp", wantErr: "empty"},
		{name: "unbracketed ipv6 port", raw: "[2001:db8::1", defaultType: "udp", wantErr: "closing ']'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseDNSServer(test.raw, test.defaultType)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("ParseDNSServer(%q): err = %v, want containing %q", test.raw, err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseDNSServer(%q): unexpected err %v", test.raw, err)
			}
			if got != test.want {
				t.Fatalf("ParseDNSServer(%q) = %+v, want %+v", test.raw, got, test.want)
			}
		})
	}
}

func TestParseBootstrapDNS(t *testing.T) {
	for _, raw := range []string{"77.88.8.8", "udp://9.9.9.9:5353", "[2001:4860:4860::8888]:5353", "2001:4860:4860::8888"} {
		if _, _, err := ParseBootstrapDNS(raw); err != nil {
			t.Errorf("ParseBootstrapDNS(%q) = %v, want nil", raw, err)
		}
	}
	for _, raw := range []string{"dns.example", "tls://1.1.1.1:853", "https://1.1.1.1/dns-query", "1.1.1.1:0", ""} {
		if _, _, err := ParseBootstrapDNS(raw); err == nil {
			t.Errorf("ParseBootstrapDNS(%q): expected error", raw)
		}
	}
	host, port, err := ParseBootstrapDNS("udp://9.9.9.9:5353")
	if err != nil || host != "9.9.9.9" || port != 5353 {
		t.Fatalf("got %q %d %v", host, port, err)
	}
}
