import { describe, expect, it } from 'vitest';
import { PROXY_LINK_SCHEMES, validateProxyUrl } from '../validateProxyUrl';
import {
  validateMieruConfigUrl,
  validateMieruSimpleUrl,
  validateTrustTunnelUrl,
} from '../validateTtMieruUrl';
import {
  detectPasted,
  protocolName,
  sourceAutoLabel,
} from '../../podkop/sources';

// base64url of non-empty arbitrary bytes (the engine decoder validates the protobuf itself)
const TT_PAYLOAD = btoa('trust-tunnel-protobuf-bytes')
  .replace(/\+/g, '-')
  .replace(/\//g, '_')
  .replace(/=+$/, '');

describe('TrustTunnel and Mieru link schemes', () => {
  it('are listed in PROXY_LINK_SCHEMES and mapped to outbound protocols', () => {
    for (const scheme of ['tt', 'mieru', 'mierus']) {
      expect(PROXY_LINK_SCHEMES).toContain(scheme);
    }
    expect(protocolName('tt')).toBe('trusttunnel');
    expect(protocolName('mieru')).toBe('mieru');
    expect(protocolName('mierus')).toBe('mieru');
  });

  it('accepts valid tt, mieru and mierus links through validateProxyUrl', () => {
    const validLinks = [
      `tt://?${TT_PAYLOAD}#TT%20One`,
      `tt://?${TT_PAYLOAD}`,
      'mieru://' + btoa('mieru config') + '#Mieru',
      'mierus://user:pass@example.com?profile=default&port=8443&protocol=TCP#M1',
      'mierus://user:pass@[2001:db8::1]?profile=p&port=8443&port=9000-9002&protocol=TCP&protocol=UDP',
      'mierus://u:p@host.example?profile=p&port=443&protocol=TCP&mtu=1400',
    ];
    for (const link of validLinks) {
      expect(validateProxyUrl(link).valid, link).toBe(true);
    }
  });

  it('refuses malformed tt, mieru and mierus links', () => {
    const badLinks = [
      'tt://host.example:443',
      'tt://?!!!not-base64',
      'tt://?#empty',
      'mieru://',
      'mieru://not base64!!!',
      'mierus://user@example.com?profile=p&port=443&protocol=TCP', // no password
      'mierus://:pass@example.com?profile=p&port=443&protocol=TCP', // no user
      'mierus://u:p@example.com?port=443&protocol=TCP', // no profile
      'mierus://u:p@example.com?profile=p&protocol=TCP', // no ports
      'mierus://u:p@example.com?profile=p&port=443&port=444&protocol=TCP', // count mismatch
      'mierus://u:p@example.com?profile=p&port=0&protocol=TCP',
      'mierus://u:p@example.com?profile=p&port=443&protocol=SCTP',
    ];
    for (const link of badLinks) {
      expect(validateProxyUrl(link).valid, link).toBe(false);
    }
    expect(validateTrustTunnelUrl('https://example.com').valid).toBe(false);
    expect(validateMieruConfigUrl('mierus://u:p@h').valid).toBe(false);
    expect(validateMieruSimpleUrl('mieru://AAAA').valid).toBe(false);
  });

  it('detects pasted TrustTunnel and Mieru links as server links', () => {
    const found = detectPasted(
      `tt://?${TT_PAYLOAD}#A\nmierus://u:p@example.com?profile=p&port=443&protocol=TCP#B`,
    );
    expect(found.kind).toBe('links');
    expect(found.links).toHaveLength(2);

    expect(
      sourceAutoLabel({
        '.name': 'src1',
        type: 'subscription',
        url: '/etc/prohod/local-list.yaml',
      }),
    ).toBe('/etc/prohod/local-list.yaml');
  });
});
