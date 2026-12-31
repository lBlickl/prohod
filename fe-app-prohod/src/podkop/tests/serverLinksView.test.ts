import { describe, expect, it } from 'vitest';
import {
  SERVER_PROTOCOLS,
  formatServerLinksText,
  parseServerLinksReply,
  serverFirewallTransports,
  serverLinksFileName,
  summarizeServerLinks,
  validateInterfaceName,
  validatePublicAddress,
  validateServerPort,
  validateServerUsername,
} from '../serverLinksView';

describe('serverLinksView validators and port matrix', () => {
  it('lists the 12 supported server protocols', () => {
    expect(SERVER_PROTOCOLS).toHaveLength(12);
    expect(SERVER_PROTOCOLS).toContain('trusttunnel');
    expect(SERVER_PROTOCOLS).toContain('mieru');
  });

  it('validates ports and refuses Prohod reserved ports and mixed ports', () => {
    expect(validateServerPort('443')).toBe(true);
    expect(validateServerPort('1')).toBe(true);
    expect(validateServerPort('65535')).toBe(true);
    for (const bad of ['0', '65536', '-1', 'abc', '1.5', '', '  ']) {
      expect(validateServerPort(bad)).toBeTypeOf('string');
    }
    for (const reserved of [
      53, 9090, 1602, 1603, 1604, 1605, 1606, 1607, 1608,
    ]) {
      expect(validateServerPort(String(reserved))).toBeTypeOf('string');
    }
    expect(validateServerPort('8443', [8443])).toBeTypeOf('string');
  });

  it('validates usernames and interface names', () => {
    expect(validateServerUsername('alice_1@x.y-z')).toBe(true);
    for (const bad of [
      '',
      'bad name',
      'a"b',
      'кавычки',
      'a\\b',
      'x'.repeat(65),
    ]) {
      expect(validateServerUsername(bad)).toBeTypeOf('string');
    }
    expect(validateInterfaceName('pppoe-wan')).toBe(true);
    expect(validateInterfaceName('br-lan')).toBe(true);
    for (const bad of ['', 'eth;1', 'way-too-long-interface-name']) {
      expect(validateInterfaceName(bad)).toBeTypeOf('string');
    }
  });

  it('validates public addresses and rejects wildcard or scheme URLs', () => {
    for (const good of [
      'vpn.example.com',
      '203.0.113.4',
      '2001:db8::1',
      '[2001:db8::1]',
    ]) {
      expect(validatePublicAddress(good)).toBe(true);
    }
    expect(validatePublicAddress('')).toBe(true);
    expect(validatePublicAddress('', false)).toBeTypeOf('string');
    for (const bad of [
      '0.0.0.0',
      '::',
      'https://vpn.example.com',
      'vpn.example.com:443/path',
      '999.1.1.1',
      'bad host',
    ]) {
      expect(validatePublicAddress(bad)).toBeTypeOf('string');
    }
  });

  it('computes the exact TCP/UDP firewall matrix per protocol', () => {
    for (const p of [
      'vless',
      'trojan',
      'vmess',
      'anytls',
      'mixed',
      'http',
      'socks',
    ]) {
      expect(serverFirewallTransports(p)).toEqual(['tcp']);
    }
    expect(serverFirewallTransports('shadowsocks')).toEqual(['tcp', 'udp']);
    expect(serverFirewallTransports('hysteria2')).toEqual(['udp']);
    expect(serverFirewallTransports('tuic')).toEqual(['udp']);
    expect(serverFirewallTransports('mieru', { transport: 'TCP' })).toEqual([
      'tcp',
    ]);
    expect(serverFirewallTransports('mieru', { transport: 'UDP' })).toEqual([
      'udp',
    ]);
    expect(serverFirewallTransports('trusttunnel', { network: 'tcp' })).toEqual(
      ['tcp'],
    );
    expect(serverFirewallTransports('trusttunnel', { network: 'udp' })).toEqual(
      ['udp'],
    );
    expect(
      serverFirewallTransports('trusttunnel', { network: 'tcp_udp' }),
    ).toEqual(['tcp', 'udp']);
  });
});

describe('serverLinksView reply parsing and export', () => {
  const item = {
    server_name: 's1',
    server_label: 'My <b>server</b>',
    client_name: 'alice',
    protocol: 'vless',
    label: 'My server · alice',
    url: 'vless://u@example.com:443#A',
    outbound_json: '{"type":"vless"}',
  };

  it('parses ubus ExecResult, raw strings and arrays, and surfaces errors', () => {
    const json = JSON.stringify([item]);
    expect(
      parseServerLinksReply({ code: 0, stdout: json, stderr: '' }).links,
    ).toHaveLength(1);
    expect(parseServerLinksReply(json).links).toHaveLength(1);
    expect(parseServerLinksReply([item]).links).toHaveLength(1);
    expect(
      parseServerLinksReply({ code: 1, stdout: '', stderr: 'no keys yet' })
        .error,
    ).toBe('no keys yet');
    expect(
      parseServerLinksReply({ code: 0, stdout: 'not json', stderr: '' }).error,
    ).not.toBe('');
    expect(
      parseServerLinksReply({ code: 0, stdout: '{"not":"array"}', stderr: '' })
        .error,
    ).not.toBe('');
    expect(parseServerLinksReply(null).links).toEqual([]);
  });

  it('formats text export with URLs, optional JSON, summaries and safe filenames', () => {
    const errorItem = {
      ...item,
      server_name: 'bad',
      url: '',
      error: 'no address',
    };
    const links = [{ ...item, disabled: true }, errorItem];
    expect(summarizeServerLinks(links)).toEqual({
      total: 2,
      ready: 0,
      errors: 1,
      disabled: 1,
    });
    const plain = formatServerLinksText(links);
    expect(plain).toContain(item.url);
    expect(plain).toContain('no address');
    const withJson = formatServerLinksText([item], true);
    expect(withJson).toContain('{"type":"vless"}');
    expect(serverLinksFileName('srv_a')).toBe('prohod-server-srv_a.txt');
    expect(serverLinksFileName('../evil name')).toBe(
      'prohod-server-evil-name.txt',
    );
    expect(serverLinksFileName()).toBe('prohod-server-links.txt');
  });
});
