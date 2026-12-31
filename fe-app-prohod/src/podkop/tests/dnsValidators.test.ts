import { describe, expect, it } from 'vitest';
import {
  hasDomainListItems,
  validateBootstrapIp,
  validateBootstrapList,
  validateDnsUri,
  validateDnsUriList,
  validateDomainListText,
  validateDomainSuffixItem,
  validateStaticHostsText,
} from '../dnsValidators';

describe('validateDnsUri', () => {
  it('accepts supported schemes, custom ports, IPv6 and DoH paths', () => {
    for (const value of [
      '1.1.1.1',
      '8.8.8.8:5353',
      'udp://1.1.1.1:5353',
      'tcp://9.9.9.9:53',
      'tls://dns.example:853',
      'https://dns.example/dns-query',
      'https://dns.example:8443/dns-query',
      'udp://[2001:4860:4860::8888]:5353',
      '[2001:4860:4860::8888]:853',
      '2001:4860:4860::8888',
    ]) {
      expect(validateDnsUri(value, 'doh').valid, value).toBe(true);
      expect(validateDnsUri(value, 'udp').valid, value).toBe(true);
    }
    expect(validateDnsUri('dns.example/dns-query', 'doh').valid).toBe(true);
    expect(validateDnsUri('dns.example/dns-query', 'udp').valid).toBe(false);
  });

  it('rejects QUIC schemes, userinfo, fragments, queries, bad ports and non-DoH paths with clear messages', () => {
    const cases: [string, RegExp][] = [
      ['quic://dns.example:853', /QUIC DNS/],
      ['h3://dns.example', /QUIC DNS/],
      ['ftp://1.1.1.1', /scheme/i],
      ['https://user:pw@dns.example/q', /password|Login/],
      ['user@1.1.1.1', /password|Login/],
      ['https://dns.example/q#x', /fragment/],
      ['https://dns.example/dns-query?foo=bar', /Query parameters/],
      ['1.1.1.1:0', /port/],
      ['1.1.1.1:65536', /port/],
      ['1.1.1.1:abc', /port/],
      ['udp://1.1.1.1/dns-query', /path/],
      ['', /empty/],
    ];
    for (const [value, pattern] of cases) {
      const result = validateDnsUri(value);
      expect(result.valid, value).toBe(false);
      expect(result.message, value).toMatch(pattern);
    }
  });

  it('validates 1..4 DNS URI lists', () => {
    expect(validateDnsUriList(['1.1.1.1']).valid).toBe(true);
    expect(validateDnsUriList([]).valid).toBe(false);
    expect(
      validateDnsUriList([
        '1.1.1.1',
        '1.1.1.2',
        '1.1.1.3',
        '1.1.1.4',
        '1.1.1.5',
      ]).valid,
    ).toBe(false);
    expect(validateDnsUriList(['quic://1.1.1.1']).valid).toBe(false);
  });
});

describe('bootstrap validators', () => {
  it('accepts only literal IPs with optional port', () => {
    expect(validateBootstrapIp('77.88.8.8').valid).toBe(true);
    expect(validateBootstrapIp('udp://1.1.1.1:5353').valid).toBe(true);
    expect(validateBootstrapIp('[2001:4860:4860::8888]:53').valid).toBe(true);
    expect(validateBootstrapIp('dns.example').valid).toBe(false);
    expect(validateBootstrapIp('tls://1.1.1.1').valid).toBe(false);
    expect(validateBootstrapIp('127.0.0.1').valid).toBe(false);
    expect(validateBootstrapList(['1.1.1.1', '9.9.9.9']).valid).toBe(true);
    expect(validateBootstrapList([]).valid).toBe(false);
  });
});

describe('static hosts and domain validators', () => {
  it('accepts both static hosts syntaxes with comments and dedupes', () => {
    expect(
      validateStaticHostsText(
        '# comment\n192.168.1.10 nas.lan nas\nnas2.lan 192.168.1.11 2001:db8::11 # inline\n',
      ).valid,
    ).toBe(true);
    expect(validateStaticHostsText('').valid).toBe(true);
    for (const bad of [
      '192.168.1.10',
      'nas.lan',
      'nas.lan not-an-ip',
      '*.wild.lan 192.168.1.1',
      'bad!.domain 1.2.3.4',
      '1.2.3.4 2001:db8::1',
      'example.com 999.1.1.1',
    ]) {
      expect(validateStaticHostsText(bad).valid, bad).toBe(false);
    }
    expect(validateStaticHostsText('1.1.1.1 a.lan\n'.repeat(1001)).valid).toBe(
      false,
    );
  });

  it('validates DNS rule domain items and non-empty domain conditions', () => {
    expect(validateDomainSuffixItem('.example.com').valid).toBe(true);
    expect(validateDomainSuffixItem('*.example.com').valid).toBe(true);
    expect(validateDomainSuffixItem('1.2.3.4').valid).toBe(false);
    expect(validateDomainSuffixItem('bad!.example').valid).toBe(false);
    expect(validateDomainListText('example.com\n')).toBeDefined();
    expect(hasDomainListItems([], 'example.com')).toBe(true);
    expect(hasDomainListItems(['.sub.example.com'], '')).toBe(true);
    expect(hasDomainListItems([], '')).toBe(false);
    expect(hasDomainListItems([], '// only a comment\n')).toBe(false);
  });
});
