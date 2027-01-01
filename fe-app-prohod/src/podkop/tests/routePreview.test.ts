import { describe, expect, it } from 'vitest';
import {
  cidrContains,
  domainMatchesSuffix,
  isIPText,
  ruleMeaningPhrase,
  ruleOverlaps,
  sectionDomainSuffixes,
  sectionExcludedSuffixes,
  simulateRoute,
  type PreviewSection,
} from '../routePreview';

describe('IP, CIDR and domain suffix primitives', () => {
  it('matches IPv4 and IPv6 addresses inside CIDRs and rejects other families', () => {
    expect(cidrContains('192.168.1.0/24', '192.168.1.195')).toBe(true);
    expect(cidrContains('192.168.1.0/24', '192.168.2.10')).toBe(false);
    expect(cidrContains('10.0.0.1', '10.0.0.1')).toBe(true);
    expect(cidrContains('2001:db8::/32', '2001:db8::42')).toBe(true);
    expect(cidrContains('2001:db8::/32', '2001:db9::1')).toBe(false);
    expect(cidrContains('10.0.0.0/8', '2001:db8::1')).toBe(false);
    expect(isIPText('2001:db8::1')).toBe(true);
    expect(isIPText('1.2.3.999')).toBe(false);
  });

  it('matches domain and its subdomains for domain_suffix, not sibling suffixes', () => {
    expect(domainMatchesSuffix('www.example.com', ['example.com'])).toBe(
      'example.com',
    );
    expect(domainMatchesSuffix('example.com', ['example.com'])).toBe(
      'example.com',
    );
    expect(domainMatchesSuffix('notexample.com', ['example.com'])).toBeNull();
  });

  it('strips comments and URLs and deduplicates domain items like plan.parseItems', () => {
    const s: PreviewSection = {
      name: 'r1',
      user_domain_list_type: 'text',
      user_domains_text:
        'Example.COM // comment\nhttps://sub.example.com/path, bad_domain!',
    };
    expect(sectionDomainSuffixes(s)).toEqual([
      'example.com',
      'sub.example.com',
    ]);
  });
});

describe('rule exclusions (excluded_domains)', () => {
  it('cleans, deduplicates and validates exclusion suffixes', () => {
    expect(
      sectionExcludedSuffixes({
        name: 'r1',
        excluded_domains: [
          ' .Excluded.org ',
          '.example.com',
          'EXAMPLE.com',
          'bad domain',
          '1.2.3.4',
        ],
      }),
    ).toEqual(['excluded.org', 'example.com']);
    expect(
      sectionExcludedSuffixes({ name: 'r1', excluded_domains: 'a.com, b.com' }),
    ).toEqual(['a.com', 'b.com']);
  });

  it('bypasses excluded domains and their subdomains, even for ports-only rules', () => {
    const sections: PreviewSection[] = [
      {
        name: 'vpn_rule',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'example.com',
        ports: ['443'],
        excluded_domains: ['excluded.org', 'sub.example.com'],
      },
      {
        name: 'ports_only',
        enabled: '1',
        ports: ['443'],
        excluded_domains: ['excluded.org', 'sub.example.com'],
      },
    ];
    const exits = { vpn_rule: 'servers', ports_only: 'servers' };
    for (const target of [
      'sub.example.com',
      'excluded.org',
      'deep.sub.example.com',
    ]) {
      const sim = simulateRoute(sections, exits, { target, port: 443 });
      expect(sim.winner).toBeNull();
      expect(sim.rules.every((r) => !r.matched)).toBe(true);
      expect(sim.rules[0].reason).toContain('exclusions');
    }
    const kept = simulateRoute(sections, exits, {
      target: 'other.example.com',
      port: 443,
    });
    expect(kept.winner).toBe('vpn_rule');
  });

  it('combines excluded_domains_text with excluded_domains without duplicates', () => {
    const s: PreviewSection = {
      name: 'r1',
      excluded_domains: ['.Excluded.org', '1.2.3.4'],
      excluded_domains_text:
        '.Example.COM, sub.example.org // comment\nbad_domain! other.example.org\nhttps://site.example.com/x',
    };
    expect(sectionExcludedSuffixes(s)).toEqual([
      'excluded.org',
      'example.com',
      'sub.example.org',
      'other.example.org',
      'site.example.com',
    ]);
    expect(
      simulateRoute(
        [
          {
            ...s,
            enabled: '1',
            user_domain_list_type: 'text',
            user_domains_text: 'example.com',
          },
        ],
        { r1: 'servers' },
        { target: 'deep.sub.example.org', port: 443 },
      ).winner,
    ).toBeNull();
  });

  it('does not apply domain exclusions to IP targets', () => {
    const sim = simulateRoute(
      [
        {
          name: 'ports_only',
          enabled: '1',
          ports: ['443'],
          excluded_domains: ['excluded.org', '1.2.3.4'],
        },
      ],
      { ports_only: 'servers' },
      { target: '1.2.3.4', port: 443 },
    );
    expect(sim.winner).toBe('ports_only');
    expect(sim.rules[0].matched).toBe(true);
  });
});

describe('simulateRoute follows plan rule semantics', () => {
  it('treats a rule with no lists and no ports as taking nothing', () => {
    const sim = simulateRoute(
      [{ name: 'empty', enabled: '1', user_domain_list_type: 'disabled' }],
      { empty: 'servers' },
      { target: 'youtube.com' },
    );
    expect(sim.winner).toBeNull();
    expect(sim.rules[0].matched).toBe(false);
    expect(sim.rules[0].reason).toContain('selects nothing');
  });

  it('picks the first matching enabled rule in order and explains why later ones lose', () => {
    const sections: PreviewSection[] = [
      {
        name: 'direct_rule',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'example.com',
      },
      {
        name: 'vpn_rule',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'example.com\nyoutube.com',
      },
    ];
    const sim = simulateRoute(
      sections,
      { direct_rule: 'direct', vpn_rule: 'servers' },
      { target: 'https://www.example.com/watch' },
    );
    expect(sim.winner).toBe('direct_rule');
    expect(sim.rules.map((r) => r.matched)).toEqual([true, true]);
    expect(sim.rules[0].winner).toBe(true);
    expect(sim.rules[1].winner).toBe(false);
  });

  it('narrows domain rules by ports (AND) and supports ports-only rules', () => {
    const sections: PreviewSection[] = [
      {
        name: 'https_only',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'example.com',
        ports: ['443'],
      },
      { name: 'ssh_ports', enabled: '1', ports: ['22', '8000-9000'] },
    ];
    const ex = { https_only: 'servers', ssh_ports: 'direct' };
    expect(
      simulateRoute(sections, ex, { target: 'example.com', port: 8443 }).winner,
    ).toBe('ssh_ports');
    expect(
      simulateRoute(sections, ex, { target: 'example.com', port: 443 }).winner,
    ).toBe('https_only');
    expect(
      simulateRoute(sections, ex, { target: 'anything.org', port: 8443 })
        .winner,
    ).toBe('ssh_ports');
    expect(
      simulateRoute(sections, ex, { target: 'anything.org', port: 2222 })
        .winner,
    ).toBeNull();
  });

  it('checks only_devices with client IP and reports need for IP when missing', () => {
    const s: PreviewSection = {
      name: 'tv',
      enabled: '1',
      only_devices: ['192.168.1.150'],
      user_domain_list_type: 'text',
      user_domains_text: 'example.com',
    };
    const ex = { tv: 'servers' };
    expect(
      simulateRoute([s], ex, { target: 'example.com' }).rules[0].matched,
    ).toBe(false);
    expect(
      simulateRoute([s], ex, {
        target: 'example.com',
        clientIP: '192.168.1.195',
      }).rules[0].matched,
    ).toBe(false);
    expect(
      simulateRoute([s], ex, {
        target: 'example.com',
        clientIP: '192.168.1.150',
      }).rules[0].matched,
    ).toBe(true);
  });

  it('marks external community lists as partial rather than guessing they match', () => {
    const s: PreviewSection = {
      name: 'comm',
      enabled: '1',
      community_lists: ['russia_inside'],
    };
    const sim = simulateRoute(
      [s],
      { comm: 'servers' },
      { target: 'unknown-outside-list.example' },
    );
    expect(sim.rules[0].matched).toBe(false);
    expect(sim.rules[0].partial).toBe(true);
    expect(sim.summary).toContain('external lists');
  });
});

describe('ruleOverlaps and ruleMeaningPhrase', () => {
  it('detects full and partial domain overlaps between later and earlier rules, respecting ports and devices', () => {
    const sections: PreviewSection[] = [
      {
        name: 'first',
        label: 'First',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'example.com\nother.org',
        ports: ['443'],
      },
      {
        name: 'second',
        label: 'Second',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'sub.example.com\nnew.net',
      },
      {
        name: 'ports_diff',
        enabled: '1',
        user_domain_list_type: 'text',
        user_domains_text: 'other.org',
        ports: ['8443'],
      },
    ];
    const overlaps = ruleOverlaps(sections, {
      first: 'servers',
      second: 'direct',
      ports_diff: 'block',
    });
    expect(overlaps).toHaveLength(1);
    expect(overlaps[0].covered).toEqual(['sub.example.com']);
    expect(overlaps[0].full).toBe(false);
  });

  it('explains selection and exit, and warns when a rule selects nothing', () => {
    const phrase = ruleMeaningPhrase(
      {
        name: 'r1',
        enabled: '1',
        community_lists: ['russia_inside', 'discord'],
        user_domain_list_type: 'text',
        user_domains_text: 'a.com\nb.com',
      },
      'servers',
      'NL-1',
    );
    expect(phrase).toContain('lists: russia_inside, discord');
    expect(phrase).toContain('domains: 2');
    expect(phrase).toContain('via servers (NL-1)');

    expect(
      ruleMeaningPhrase({ name: 'empty', enabled: '1' }, 'servers'),
    ).toContain('takes nothing');
  });
});
