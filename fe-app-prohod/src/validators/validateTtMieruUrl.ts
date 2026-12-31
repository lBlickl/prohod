import { ValidationResult } from './types';
import {
  decodeBase64,
  invalid,
  linkParts,
  readServer,
  valid,
  validPort,
  wrongStart,
} from './linkAddress';

// tt://?<base64url of the TrustTunnel protobuf>#name: the payload itself is checked by the
// engine decoder on the router (common/sharelink trustTunnel)
export function validateTrustTunnelUrl(url: string): ValidationResult {
  const text = url.trim();
  const start = wrongStart(text, ['tt']);
  if (start) return invalid('TrustTunnel', start);
  const body = text.slice('tt://'.length).split('#')[0] ?? '';
  if (!body.startsWith('?')) {
    return invalid(
      'TrustTunnel',
      _('must be tt://? followed by base64url settings'),
    );
  }
  const encoded = body.slice(1);
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(encoded)) {
    return invalid('TrustTunnel', _('settings after tt://? are not base64url'));
  }
  const decoded = decodeBase64(encoded);
  if (decoded === undefined || decoded.length === 0) {
    return invalid(
      'TrustTunnel',
      _('settings after tt://? are empty or not base64'),
    );
  }
  return valid();
}

// mieru://<base64 protobuf>#name: a whole Mieru client configuration in standard base64
export function validateMieruConfigUrl(url: string): ValidationResult {
  const text = url.trim();
  const start = wrongStart(text, ['mieru']);
  if (start) return invalid('Mieru', start);
  const encoded = text.slice('mieru://'.length).split('#')[0] ?? '';
  if (!encoded || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    return invalid(
      'Mieru',
      _('mieru:// must be followed by base64 of the client config'),
    );
  }
  const decoded = decodeBase64(encoded);
  if (decoded === undefined || decoded.length === 0) {
    return invalid('Mieru', _('invalid base64 in mieru:// link'));
  }
  return valid();
}

function validMieruPortItem(text: string): boolean {
  const parts = text.split('-');
  if (parts.length === 1) return validPort(parts[0] ?? '');
  if (parts.length !== 2) return false;
  const lo = parts[0] ?? '';
  const hi = parts[1] ?? '';
  return validPort(lo) && validPort(hi) && Number(lo) <= Number(hi);
}

// mierus://user:password@host[:port]?profile=NAME&port=PORT&protocol=TCP|UDP#name: the URL
// fields form of one Mieru profile as podkop-engine's sharelink parses it (profile, at least
// one port/protocol pair with matching counts, TCP or UDP, a user and a password)
export function validateMieruSimpleUrl(url: string): ValidationResult {
  const text = url.trim();
  const start = wrongStart(text, ['mierus']);
  if (start) return invalid('Mieru', start);
  const server = readServer(text, false);
  if (typeof server === 'string') return invalid('Mieru', server);
  const user = server.user ?? '';
  const colon = user.indexOf(':');
  if (colon <= 0 || user.slice(colon + 1) === '') {
    return invalid('Mieru', _('needs a user name and a password before @'));
  }
  const query = new URLSearchParams(linkParts(text).query);
  if (!query.get('profile')) {
    return invalid('Mieru', _('needs the profile parameter (?profile=...)'));
  }
  const ports = query.getAll('port');
  const protocols = query.getAll('protocol');
  if (!ports.length || ports.length !== protocols.length) {
    return invalid(
      'Mieru',
      _('needs the same non-zero number of port and protocol parameters'),
    );
  }
  for (let i = 0; i < ports.length; i++) {
    if (!validMieruPortItem(ports[i] ?? '')) {
      return invalid('Mieru', _('invalid port in the port parameter'));
    }
    const protocol = protocols[i] ?? '';
    if (protocol !== 'TCP' && protocol !== 'UDP') {
      return invalid('Mieru', _('protocol must be TCP or UDP'));
    }
  }
  const mtu = query.get('mtu');
  if (mtu && (!/^\d+$/.test(mtu) || Number(mtu) < 1 || Number(mtu) > 65535)) {
    return invalid('Mieru', _('mtu must be a number from 1 to 65535'));
  }
  return valid();
}
