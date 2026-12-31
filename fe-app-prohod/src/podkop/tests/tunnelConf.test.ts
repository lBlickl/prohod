import { describe, expect, it } from 'vitest';
import { parseWireGuardConfText } from '../tunnelConf';

function key(fill: number): string {
  const bytes = new Uint8Array(32).fill(fill);
  let binary = '';
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return globalThis.btoa(binary);
}

function wgConf(ifaceExtra = '', peerExtra = ''): string {
  return (
    '[Interface]\n' +
    `PrivateKey = ${key(1)}\n` +
    'Address = 10.0.0.2/32\n' +
    ifaceExtra +
    '\n[Peer]\n' +
    `PublicKey = ${key(2)}\n` +
    'Endpoint = 192.0.2.1:51820\n' +
    'AllowedIPs = 0.0.0.0/0\n' +
    peerExtra
  );
}

describe('parseWireGuardConfText', () => {
  it('parses a standard WireGuard profile with an IPv6 endpoint and comments/CRLF', () => {
    const rawKey = key(9).replace(/=$/, '');
    const text =
      '\ufeff# comment\r\n  ; another\r\n[Interface]\r\n' +
      `PrivateKey = ${rawKey}\r\nAddress = 10.0.0.2, 2001:db8::2, 10.1.0.3/24, 10.0.0.2\r\n` +
      'MTU = 1380\r\nDNS = 1.1.1.1\r\nTable = off\r\nFwMark = 0x0\r\n\r\n' +
      '[Peer]\r\n' +
      `PublicKey = ${key(2)}\r\nPresharedKey = ${key(3)}\r\n` +
      'Endpoint = [2001:db8::99]:51820\r\nAllowedIPs = 2001:db8::1\r\nPersistentKeepalive = 25\r\nReserved = 1, 2, 255\r\n' +
      '\r\n[Peer]\r\n' +
      `PublicKey = ${key(4)}\r\nEndpoint = vpn.example.com:443\r\n`;
    const result = parseWireGuardConfText(text);
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(result.error);
    expect(result.summary).toEqual({
      peerCount: 2,
      hasAmnezia: false,
      addresses: ['10.0.0.2/32', '2001:db8::2/128', '10.1.0.3/24'],
    });
  });

  it('parses an AmneziaWG profile with Jc, S1, H1 range, I1, HeaderProtectionKey and keepalive range', () => {
    const text =
      '[Interface]\n' +
      `PrivateKey = ${key(5)}\nAddress = 10.8.0.2/32\n` +
      'Jc = 4\nJmin = 40\nJmax = 80\nS1 = 15\nS2 = 16\nS3 = 17\nS4 = 18\n' +
      'H1 = 100-200\nH2 = 300\nI1 = <c 0102>\nI2 = cafebabe\n' +
      `HeaderProtectionKey = ${key(6)}\nContentPaddingAddition = 2-9\n` +
      'RekeyTimeout = 5\nRandomTrailers = true\nDisableCookies = 0\n\n' +
      '[Peer]\n' +
      `PublicKey = ${key(7)}\nEndpoint = awg.example.net:51820\nPersistentKeepalive = 15-25\n`;
    const result = parseWireGuardConfText(text);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.summary.hasAmnezia).toBe(true);
      expect(result.summary.peerCount).toBe(1);
      expect(result.summary.addresses).toEqual(['10.8.0.2/32']);
    }

    const oneSided = parseWireGuardConfText(wgConf('Jc = 3\n'));
    expect(oneSided.ok).toBe(true);
    if (oneSided.ok) expect(oneSided.summary.hasAmnezia).toBe(true);
  });

  const bad: [string, string, string][] = [
    [
      'bad base64 private key',
      wgConf('', '').replace(key(1), 'not-base64!'),
      'PrivateKey',
    ],
    [
      'short private key',
      wgConf('', '').replace(key(1), key(1).slice(0, 20)),
      'PrivateKey',
    ],
    [
      'bad public key',
      wgConf('', '').replace(`PublicKey = ${key(2)}`, 'PublicKey = abc'),
      'PublicKey',
    ],
    ['bad preshared key', wgConf('', 'PresharedKey = xyz\n'), 'PresharedKey'],
    ['bad port zero', wgConf('', '').replace(':51820', ':0'), 'Endpoint'],
    ['bad port high', wgConf('', '').replace(':51820', ':65536'), 'Endpoint'],
    [
      'missing port',
      wgConf('', '').replace('192.0.2.1:51820', '192.0.2.1'),
      'Endpoint',
    ],
    [
      'unbracketed IPv6 endpoint',
      wgConf('', '').replace('192.0.2.1:51820', '2001:db8::1:51820'),
      'Endpoint',
    ],
    [
      'missing peer',
      '[Interface]\nPrivateKey = ' + key(1) + '\nAddress = 10.0.0.2/32\n',
      'no [Peer]',
    ],
    [
      'missing Interface',
      '[Peer]\nPublicKey = ' + key(2) + '\nEndpoint = 1.2.3.4:51820\n',
      '[Interface]',
    ],
    ['duplicate Interface', wgConf('') + '\n[Interface]\n', 'more than once'],
    [
      'unknown section',
      wgConf('').replace('[Peer]', '[PeerExtra]'),
      'unknown section',
    ],
    [
      'script hook PostUp',
      wgConf('PostUp = ip link set dev wg0 up\n'),
      'hooks are not executed',
    ],
    [
      'script hook PreDown',
      wgConf('PreDown = reboot\n'),
      'hooks are not executed',
    ],
    ['unknown Interface key typo', wgConf('PrivatKey = abc\n'), 'unknown key'],
    ['unsupported Jd key', wgConf('Jd = 10\n'), 'unknown key'],
    ['unknown Peer key', wgConf('', 'PublicKye = abc\n'), 'unknown key'],
    [
      'duplicate PrivateKey',
      wgConf(`PrivateKey = ${key(8)}\n`),
      'duplicate key',
    ],
    [
      'duplicate Jc case-insensitive',
      wgConf('jc = 1\nJC = 2\n'),
      'duplicate key',
    ],
    ['nonzero FwMark', wgConf('FwMark = 0x10000\n'), 'FwMark'],
    ['MTU below range', wgConf('MTU = 1200\n'), 'MTU'],
    ['ListenPort zero', wgConf('ListenPort = 0\n'), 'ListenPort'],
    ['reversed H1 range', wgConf('H1 = 20-10\n'), 'H1'],
    ['range for int Jc', wgConf('Jc = 1-5\n'), 'Jc'],
    ['I1 control character', wgConf('I1 = ab\tcd\n'), 'I1'],
    [
      'bad HeaderProtectionKey',
      wgConf('HeaderProtectionKey = abcd\n'),
      'HeaderProtectionKey',
    ],
    ['bad AllowedIPs', wgConf('', 'AllowedIPs = 10.0.0.0/99\n'), 'AllowedIPs'],
    [
      'reversed keepalive range',
      wgConf('', 'PersistentKeepalive = 30-10\n'),
      'PersistentKeepalive',
    ],
    ['bad Reserved count', wgConf('', 'Reserved = 1, 2\n'), 'Reserved'],
    ['bad Reserved byte', wgConf('', 'Reserved = 1, 2, 300\n'), 'Reserved'],
    ['NUL byte', wgConf('') + '\x00', 'NUL'],
    ['oversize text', wgConf('') + 'a'.repeat(256 * 1024), 'larger'],
    [
      'keys outside section',
      'PrivateKey = ' + key(1) + '\n' + wgConf(''),
      'outside a section',
    ],
  ];

  it.each(bad)('rejects %s', (_name, text, expected) => {
    const result = parseWireGuardConfText(text);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toContain(expected);
  });

  it('accepts at most 64 peers', () => {
    let text = wgConf();
    for (let i = 0; i < 63; i++) {
      text += `\n[Peer]\nPublicKey = ${key(2)}\nEndpoint = 192.0.2.2:51820\n`;
    }
    const ok = parseWireGuardConfText(text);
    expect(ok.ok).toBe(true);
    text += `\n[Peer]\nPublicKey = ${key(2)}\nEndpoint = 192.0.2.2:51820\n`;
    expect(parseWireGuardConfText(text).ok).toBe(false);
  });

  it('rejects malformed IPv6 and CIDR prefixes', () => {
    for (const address of ['2001:::1/128', '2001:db8::1/129', '10.0.0.2/33']) {
      expect(
        parseWireGuardConfText(
          wgConf('').replace('Address = 10.0.0.2/32', `Address = ${address}`),
        ).ok,
      ).toBe(false);
    }
  });
});
