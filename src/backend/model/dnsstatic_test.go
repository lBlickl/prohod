package model

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseStaticHosts(t *testing.T) {
	text := `
# comment line
192.0.2.10 nas.example.com nas
nas2.example.com 192.0.2.10 2001:db8::10 192.0.2.10
2001:db8::20 v6.example.com # trailing comment
http://Example.COM./path 192.0.2.30
*.wild.example 192.0.2.40
`
	_, err := ParseStaticHosts(text)
	if err == nil || !strings.Contains(err.Error(), "wildcard") {
		t.Fatalf("expected wildcard error, got %v", err)
	}

	text = `
# comment line
192.0.2.10 nas.example.com nas
nas2.example.com 192.0.2.10 2001:db8::10 192.0.2.10
2001:db8::20 v6.example.com # trailing comment
http://Example.COM./path 192.0.2.30
`
	got, err := ParseStaticHosts(text)
	if err != nil {
		t.Fatal(err)
	}
	wantDomains := []string{"example.com", "nas", "nas.example.com", "nas2.example.com", "v6.example.com"}
	if !reflect.DeepEqual(got.Domains, wantDomains) {
		t.Fatalf("domains = %v, want %v", got.Domains, wantDomains)
	}
	if !reflect.DeepEqual(got.Predefined["nas.example.com"], []string{"192.0.2.10"}) {
		t.Fatalf("nas.example.com = %v", got.Predefined["nas.example.com"])
	}
	if !reflect.DeepEqual(got.Predefined["nas2.example.com"], []string{"192.0.2.10", "2001:db8::10"}) {
		t.Fatalf("nas2.example.com dedupe/family = %v", got.Predefined["nas2.example.com"])
	}

	for _, bad := range []string{
		"192.0.2.1",                   // IP without domain
		"example.com",                 // domain without IP
		"example.com other.example",   // domain without any IP
		"192.0.2.1 2001:db8::1",       // IP only
		"not a domain ip 192.0.2.1",   // multiple domains before IP with non-domain token
		"bad_domain!.example 1.2.3.4", // invalid chars
		"example.com 999.1.1.1",       // invalid IP
	} {
		if _, err := ParseStaticHosts(bad); err == nil {
			t.Errorf("ParseStaticHosts(%q) expected error", bad)
		}
	}
	// 1001 lines rejected
	over := strings.Repeat("1.2.3.4 a.example\n", 1001)
	if _, err := ParseStaticHosts(over); err == nil {
		t.Error("expected cap error for 1001 lines")
	}
}

func TestDNSDomainItems(t *testing.T) {
	got := DNSDomainItems(".Example.com\n*.other.example // note\nhttps://site.example/page, fourth.example\n1.2.3.4\nrouter.lan")
	want := []string{"example.com", "other.example", "site.example", "fourth.example", "router.lan"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DNSDomainItems = %v, want %v", got, want)
	}
}
