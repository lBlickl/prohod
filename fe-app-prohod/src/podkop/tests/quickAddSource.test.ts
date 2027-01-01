import { describe, expect, it } from 'vitest';
import { classifyQuickInput, planQuickAdd } from '../quickAddSource';

const VALID_CONF = `[Interface]
PrivateKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=
Address = 10.0.0.2/32

[Peer]
PublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
`;

describe('classifyQuickInput', () => {
  it('recognizes https subscription URLs, proxy links and WG .conf profiles', () => {
    const sub = classifyQuickInput('https://provider.example/sub/secret-token');
    expect(sub.ok && sub.spec.kind).toBe('subscription');

    const links = classifyQuickInput(
      'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@nl.example.org:443?security=reality#NL',
    );
    expect(links.ok && links.spec.kind).toBe('links');
    expect(links.ok && links.spec.links).toHaveLength(1);

    const tun = classifyQuickInput(VALID_CONF);
    expect(tun.ok && tun.spec.kind).toBe('tunnel');
    expect(tun.ok && tun.spec.tunnelConf).toContain('PrivateKey');
  });

  it('refuses encrypted Happ links and hook-carrying conf files with a clear error', () => {
    const happ = classifyQuickInput('happ://crypt5abc');
    expect(!happ.ok && happ.error.length > 0).toBe(true);

    const badConf = classifyQuickInput(
      VALID_CONF.replace('[Interface]', '[Interface]\nPostUp = echo hack'),
    );
    expect(!badConf.ok && badConf.error.length > 0).toBe(true);
  });
});

describe('planQuickAdd presets and target rule safety', () => {
  const freshSections = [
    {
      '.name': 'main',
      '.type': 'section',
      enabled: '1',
      community_lists: ['russia_inside', 'discord'],
    },
  ];
  const freshSources = [{ '.name': 'src1', '.type': 'source', type: '' }];

  it('attaches to an unfilled main rule on fresh install with custom domain preset clearing community lists', () => {
    const spec = classifyQuickInput(
      'vless://6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11@nl.example.org:443#NL',
    );
    if (!spec.ok) throw new Error('classify failed');
    const res = planQuickAdd({
      spec: spec.spec,
      preset: 'custom',
      customDomains: 'Example.com, sub.test.org',
      sections: freshSections,
      sources: freshSources,
      members: [{ section: 'main', role: 'server', source: 'src1' }],
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.plan.ruleName).toBe('main');
    expect(res.plan.newRule).toBe(false);
    expect(res.plan.sourceName).toBe('src2');
    expect(res.plan.ruleFields.user_domain_list_type).toBe('text');
    expect(res.plan.ruleFields.user_domains_text).toBe(
      'example.com\nsub.test.org',
    );
    expect(res.plan.ruleUnsets).toContain('community_lists');
    expect(res.plan.members).toEqual([
      { section: 'main', role: 'server', source: 'src2' },
    ]);
  });

  it('never mutates an already configured rule: creates a separate new rule instead', () => {
    const spec = classifyQuickInput('https://sub.example.com/list');
    if (!spec.ok) throw new Error('classify failed');
    const res = planQuickAdd({
      spec: spec.spec,
      preset: 'ports',
      customPorts: '443, 8000-9000',
      sections: [
        {
          '.name': 'main',
          '.type': 'section',
          enabled: '1',
          community_lists: ['youtube'],
        },
      ],
      sources: [
        {
          '.name': 'src1',
          '.type': 'source',
          type: 'links',
          link: ['vless://a@1.2.3.4:443'],
        },
      ],
      members: [{ section: 'main', role: 'server', source: 'src1' }],
    });
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.plan.newRule).toBe(true);
    expect(res.plan.ruleName).not.toBe('main');
    expect(res.plan.ruleFields.ports).toEqual(['443', '8000-9000']);
    expect(res.plan.ruleUnsets).toContain('community_lists');
  });

  it('rejects empty custom domains and invalid ports with specific messages', () => {
    const spec = classifyQuickInput('https://sub.example.com/list');
    if (!spec.ok) throw new Error('classify failed');
    const badDom = planQuickAdd({
      spec: spec.spec,
      preset: 'custom',
      customDomains: '   ',
      sections: freshSections,
      sources: freshSources,
      members: [],
    });
    expect(!badDom.ok && badDom.error.length > 5).toBe(true);

    const badPorts = planQuickAdd({
      spec: spec.spec,
      preset: 'ports',
      customPorts: '99999',
      sections: freshSections,
      sources: freshSources,
      members: [],
    });
    expect(!badPorts.ok && badPorts.error.length > 5).toBe(true);
  });
});
