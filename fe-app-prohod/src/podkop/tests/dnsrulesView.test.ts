import { describe, expect, it } from 'vitest';
import { loadView, type Settings } from './viewHarness';

const BASE: Settings = {
  settings: { '.type': 'settings' },
  proxy1: { '.type': 'section', label: 'Proxy one', enabled: '1' },
  off1: { '.type': 'section', label: 'Off rule', enabled: '0' },
  dr1: {
    '.type': 'dns_rule',
    label: 'Streaming DNS',
    enabled: '1',
    user_domains: ['streaming.example'],
    dns_server: ['udp://1.1.1.1:53', 'https://dns.example/dns-query'],
    dns_fallback_strategy: 'order',
  },
};

function open(settings: Settings = structuredClone(BASE)) {
  const view = loadView('dnsrules.js', settings);
  view.exports.createDnsRulesContent(view.section);
  return view;
}

describe('dnsrules.js view', () => {
  it('exports createDnsRulesContent and builds columns and modal fields on the given GridSection', () => {
    const { section, exports } = open();
    expect(typeof exports.createDnsRulesContent).toBe('function');
    expect(section.anonymous).toBe(false);
    expect(section.addremove).toBe(true);

    const modalOnly = section.children
      .filter((child) => child.modalonly)
      .map((child) => child.option);
    expect(modalOnly).toEqual([
      'user_domains',
      'user_domains_text',
      'dns_server',
      'dns_fallback_strategy',
      'dns_detour_enabled',
      'dns_detour_section',
    ]);
    // every option is either a grid column or a modal option (no stray options)
    expect(section.children.map((c) => c.option)).toEqual([
      'enabled',
      'label',
      '_summary',
      ...modalOnly,
    ]);
    expect(section.lookup('dns_detour_section').deps).toEqual([
      { dns_detour_enabled: '1' },
    ]);
    expect(section.lookup('dns_detour_section').retain).toBe(true);
    expect(section.lookup('dns_fallback_strategy').keylist).toEqual([
      'order',
      'fastest',
    ]);
  });

  it('summarizes a row and keeps a stale route section selectable in the widget', async () => {
    const view = open();
    await view.section.loadOptions('dr1');
    const summary = view.section.lookup('_summary');
    expect(summary.textvalue('dr1')).toContain('udp://1.1.1.1:53');

    const detourSection = view.section.lookup('dns_detour_section');
    detourSection.cfgvalue('dr1', 'goneSection');
    detourSection.renderWidget('dr1', 0, 'goneSection');
    expect(detourSection.keylist).toContain('goneSection');
    expect(detourSection.keylist).toContain('proxy1');
    expect(detourSection.keylist).toContain('off1');
  });

  it('validates domains text, domain list items, DNS URI lists and detour section', async () => {
    const view = open();
    await view.section.loadOptions('dr1');
    const domainsText = view.section.lookup('user_domains_text');
    const domainsList = view.section.lookup('user_domains');
    const servers = view.section.lookup('dns_server');
    const detour = view.section.lookup('dns_detour_section');
    const detourFlag = view.section.lookup('dns_detour_enabled');

    // domains present in list suffice even with empty text
    expect(domainsText.call('validate', 'dr1', '')).toBe(true);
    domainsList.window.dr1 = [];
    domainsText.window.dr1 = '';
    expect(domainsText.call('validate', 'dr1', '')).toContain(
      'at least one domain',
    );
    expect(
      domainsText.call(
        'validate',
        'dr1',
        '.example.com\n// comment\nbad!.example',
      ),
    ).toContain('Invalid domain');

    expect(domainsList.call('validate', 'dr1', '.example.com')).toBe(true);
    expect(domainsList.call('validate', 'dr1', 'quic://example.com')).not.toBe(
      true,
    );

    // 1..4 DNS URIs
    servers.window.dr1 = ['udp://1.1.1.1:5353', 'tcp://9.9.9.9:53'];
    expect(
      servers.call('validate', 'dr1', 'https://dns.example:8443/dns-query'),
    ).toBe(true);
    expect(servers.call('validate', 'dr1', 'quic://1.1.1.1')).toContain(
      'QUIC DNS',
    );
    servers.window.dr1 = [];
    expect(servers.call('validate', 'dr1', '')).toContain('1 to 4');
    servers.window.dr1 = [
      '1.1.1.1',
      '1.1.1.2',
      '1.1.1.3',
      '1.1.1.4',
      '1.1.1.5',
    ];
    expect(servers.call('validate', 'dr1', '1.1.1.1')).toContain('4');

    detourFlag.window.dr1 = '1';
    expect(detour.call('validate', 'dr1', '')).toContain(
      'Choose a route section',
    );
    expect(detour.call('validate', 'dr1', 'proxy1')).toBe(true);
  });

  it('exports pure validators for reuse', () => {
    const { exports } = open();
    expect(exports.validateDnsUriValue('udp://[2001:db8::1]:5353').valid).toBe(
      true,
    );
    expect(exports.validateDnsUriValue('https://u:p@host/q').valid).toBe(false);
    expect(
      exports.validateDnsServers(['1.1.1.1', 'tls://dns.example:8853']).valid,
    ).toBe(true);
    expect(exports.validateDnsServers([]).valid).toBe(false);
    expect(exports.validateDnsRuleDomains(['example.com'], '').valid).toBe(
      true,
    );
    expect(exports.validateDnsRuleDomains([], '   ').valid).toBe(false);
  });
});
