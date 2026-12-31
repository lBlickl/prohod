// Pure parser for WireGuard and AmneziaWG .conf INI profiles, mirroring the backend's
// model.ParseWireGuardConf (src/backend/model/tunnel.go) for LuCI validation and previews.
// No sing-box or LuCI imports.

export interface TunnelConfSummary {
  peerCount: number;
  hasAmnezia: boolean;
  addresses: string[];
}

export type TunnelConfParseResult =
  | { ok: true; summary: TunnelConfSummary }
  | { ok: false; error: string };

const MAX_CONF_BYTES = 256 * 1024;
const MAX_PEERS = 64;
const MAX_I_VALUE_LEN = 4096;

const INT_AMNEZIA_KEYS: Record<string, string> = {
  jc: 'Jc',
  jmin: 'Jmin',
  jmax: 'Jmax',
  s1: 'S1',
  s2: 'S2',
  s3: 'S3',
  s4: 'S4',
};

const RANGE_AMNEZIA_KEYS: Record<string, string> = {
  h1: 'H1',
  h2: 'H2',
  h3: 'H3',
  h4: 'H4',
  contentpaddingaddition: 'ContentPaddingAddition',
  rekeyaftertime: 'RekeyAfterTime',
  rekeytimeout: 'RekeyTimeout',
  rejectaftertime: 'RejectAfterTime',
  keepalivetimeout: 'KeepaliveTimeout',
  maxhandshakeattempts: 'MaxHandshakeAttempts',
};

const PACKET_AMNEZIA_KEYS: Record<string, string> = {
  i1: 'I1',
  i2: 'I2',
  i3: 'I3',
  i4: 'I4',
  i5: 'I5',
};

const BOOL_AMNEZIA_KEYS: Record<string, string> = {
  randomtrailers: 'RandomTrailers',
  disablecookies: 'DisableCookies',
};

const PLAIN_INTERFACE_KEYS: Record<string, string> = {
  privatekey: 'PrivateKey',
  address: 'Address',
  mtu: 'MTU',
  listenport: 'ListenPort',
  dns: 'DNS',
  table: 'Table',
  fwmark: 'FwMark',
  headerprotectionkey: 'HeaderProtectionKey',
};

const HOOK_KEYS = new Set(['postup', 'postdown', 'preup', 'predown']);

const PEER_KEYS: Record<string, string> = {
  publickey: 'PublicKey',
  presharedkey: 'PresharedKey',
  endpoint: 'Endpoint',
  allowedips: 'AllowedIPs',
  persistentkeepalive: 'PersistentKeepalive',
  reserved: 'Reserved',
};

function canonicalInterfaceKey(key: string): string | undefined {
  const lower = key.toLowerCase();
  if (PLAIN_INTERFACE_KEYS[lower]) return PLAIN_INTERFACE_KEYS[lower];
  if (INT_AMNEZIA_KEYS[lower]) return 'int:' + INT_AMNEZIA_KEYS[lower];
  if (RANGE_AMNEZIA_KEYS[lower]) return 'range:' + RANGE_AMNEZIA_KEYS[lower];
  if (PACKET_AMNEZIA_KEYS[lower]) return 'packet:' + PACKET_AMNEZIA_KEYS[lower];
  if (BOOL_AMNEZIA_KEYS[lower]) return 'bool:' + BOOL_AMNEZIA_KEYS[lower];
  return undefined;
}

function uintText(text: string, max: number): number | undefined {
  if (!/^\d+$/.test(text)) return undefined;
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < 0 || value > max)
    return undefined;
  return value;
}

function checkRange(text: string): boolean {
  const dash = text.indexOf('-');
  if (dash < 0) return uintText(text, 0xffffffff) !== undefined;
  const from = uintText(text.slice(0, dash), 0xffffffff);
  const to = uintText(text.slice(dash + 1), 0xffffffff);
  return from !== undefined && to !== undefined && from <= to;
}

function decodeKey32(text: string): string | undefined {
  if (!text) return undefined;
  let padded: string;
  if (
    /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
      text,
    )
  ) {
    padded = text;
  } else if (/^[A-Za-z0-9+/]+$/.test(text) && text.length % 4 !== 1) {
    padded = text + '='.repeat((4 - (text.length % 4)) % 4);
  } else {
    return undefined;
  }
  try {
    const binary = globalThis.atob(padded);
    if (binary.length !== 32) return undefined;
    // Strict trailing bits check, then canonical padded base64.
    if (globalThis.btoa(binary) !== padded) return undefined;
    return padded;
  } catch (_e) {
    return undefined;
  }
}

function isIPv4(text: string): boolean {
  const parts = text.split('.');
  if (parts.length !== 4) return false;
  return parts.every(
    (part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255,
  );
}

function isIPv6(text: string): boolean {
  if (!text.includes(':') || text.includes('%')) return false;
  const halves = text.split('::');
  if (halves.length > 2) return false;
  const countSide = (side: string, lastSide: boolean): number => {
    if (!side) return 0;
    const groups = side.split(':');
    for (let index = 0; index < groups.length; index++) {
      const group = groups[index];
      if (group.includes('.')) {
        if (!lastSide || index !== groups.length - 1 || !isIPv4(group))
          return -1;
      } else if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
        return -1;
      }
    }
    return groups.reduce(
      (sum, group) => sum + (group.includes('.') ? 2 : 1),
      0,
    );
  };
  const left = countSide(halves[0], halves.length === 1);
  const right = halves.length === 2 ? countSide(halves[1], true) : 0;
  if (left < 0 || right < 0) return false;
  return halves.length === 1 ? left === 8 : left + right < 8;
}

function isIP(text: string): boolean {
  return isIPv4(text) || isIPv6(text);
}

function normalizePrefixes(
  text: string,
  fallback: string,
  required: boolean,
): string[] | undefined {
  if (!text.trim()) return fallback ? [fallback] : required ? undefined : [];
  const result: string[] = [];
  for (const part of text.split(',')) {
    const item = part.trim();
    if (!item) return undefined;
    let normalized = '';
    if (item.includes('/')) {
      const pieces = item.split('/');
      if (pieces.length !== 2) return undefined;
      const ip = pieces[0];
      const prefix = uintText(pieces[1], ip.includes(':') ? 128 : 32);
      if (
        !isIP(ip) ||
        prefix === undefined ||
        (ip.includes(':') && !isIPv6(ip))
      )
        return undefined;
      if (!ip.includes(':') && prefix > 32) return undefined;
      normalized = `${ip}/${prefix}`;
    } else {
      if (!isIP(item)) return undefined;
      normalized = `${item}/${isIPv4(item) ? 32 : 128}`;
    }
    if (!result.includes(normalized)) result.push(normalized);
  }
  return result;
}

function hasControlChars(text: string): boolean {
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

function validHost(host: string): boolean {
  if (!host || host.length > 253 || /\s/.test(host)) return false;
  if (
    hasControlChars(host) ||
    host.split('').some((ch) => ' /@?#[]'.includes(ch))
  )
    return false;
  if (isIP(host)) return true;
  return stringsLabelsValid(host);
}

function stringsLabelsValid(host: string): boolean {
  const labels = host.replace(/\.$/, '').split('.');
  return labels.every(
    (label) =>
      label.length > 0 &&
      label.length <= 63 &&
      !label.startsWith('-') &&
      !label.endsWith('-') &&
      /^[A-Za-z0-9-]+$/.test(label),
  );
}

function splitEndpoint(
  text: string,
): { host: string; port: number } | undefined {
  let host = '';
  let portText = '';
  if (text.startsWith('[')) {
    const close = text.indexOf(']');
    if (close < 0 || text[close + 1] !== ':') return undefined;
    host = text.slice(1, close);
    portText = text.slice(close + 2);
  } else {
    const pieces = text.split(':');
    if (pieces.length !== 2) return undefined;
    host = pieces[0];
    portText = pieces[1];
  }
  const port = uintText(portText, 65535);
  if (!validHost(host) || port === undefined || port === 0) return undefined;
  return { host, port };
}

function fail(error: string): TunnelConfParseResult {
  return { ok: false, error };
}

export function parseWireGuardConfText(text: string): TunnelConfParseResult {
  if (typeof text !== 'string' || text.length === 0) {
    return fail('Paste a WireGuard or AmneziaWG .conf profile');
  }
  if (new TextEncoder().encode(text).length > MAX_CONF_BYTES) {
    return fail('Configuration is larger than 256 KiB');
  }
  if (text.includes('\x00')) {
    return fail('Configuration contains a NUL byte');
  }
  const normalized = text.replace(/^\ufeff/, '').replace(/\r/g, '');
  let iface: Record<string, string> | null = null;
  let current: Record<string, string> | null = null;
  let section = '';
  let peerCount = 0;
  const peerValues: Record<string, string>[] = [];
  let seen = new Set<string>();

  const lines = normalized.split('\n');
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index].trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const lineNo = index + 1;
    if (line.startsWith('[') || line.endsWith(']')) {
      if (line.length < 2 || !line.startsWith('[') || !line.endsWith(']')) {
        return fail(`Line ${lineNo}: malformed section header ${line}`);
      }
      const name = line.slice(1, -1);
      seen = new Set<string>();
      if (name === 'Interface') {
        if (iface) return fail('Section [Interface] appears more than once');
        iface = {};
        current = iface;
        section = 'Interface';
      } else if (name === 'Peer') {
        if (peerCount >= MAX_PEERS)
          return fail(`More than ${MAX_PEERS} [Peer] sections`);
        const peer: Record<string, string> = {};
        peerValues.push(peer);
        peerCount++;
        current = peer;
        section = 'Peer';
      } else {
        return fail(`Line ${lineNo}: unknown section [${name}]`);
      }
      continue;
    }
    if (!current) return fail(`Line ${lineNo}: key outside a section`);
    const eq = line.indexOf('=');
    if (eq < 0) return fail(`Line ${lineNo}: expected Key = value`);
    const rawKey = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (!rawKey) return fail(`Line ${lineNo}: empty key`);
    const lower = rawKey.toLowerCase();
    if (section === 'Interface' && HOOK_KEYS.has(lower)) {
      return fail(
        `Line ${lineNo}: ${rawKey} hook is a script: hooks are not executed by Prohod`,
      );
    }
    const canonical =
      section === 'Interface'
        ? canonicalInterfaceKey(rawKey)
        : PEER_KEYS[lower];
    if (!canonical)
      return fail(`Line ${lineNo}: unknown key ${rawKey} in [${section}]`);
    if (seen.has(canonical))
      return fail(`Line ${lineNo}: duplicate key ${canonical} in [${section}]`);
    seen.add(canonical);
    current[canonical] = value;
  }

  if (!iface) return fail('Missing [Interface] section');
  if (peerValues.length === 0)
    return fail('Configuration has no [Peer] section');

  if (!decodeKey32(iface.PrivateKey || ''))
    return fail('PrivateKey must be 32 bytes in base64');
  const addresses = normalizePrefixes(iface.Address || '', '', true);
  if (!addresses || addresses.length === 0)
    return fail('[Interface] needs at least one valid Address');

  if (iface.MTU !== undefined) {
    const mtu = uintText(iface.MTU, 65535);
    if (mtu === undefined || mtu < 1280)
      return fail('MTU must be a whole number from 1280 to 65535');
  }
  if (iface.ListenPort !== undefined) {
    const port = uintText(iface.ListenPort, 65535);
    if (port === undefined || port === 0)
      return fail('ListenPort must be a port from 1 to 65535');
  }
  if (iface.FwMark !== undefined) {
    const raw = iface.FwMark;
    let mark = NaN;
    if (/^\d+$/.test(raw)) mark = Number(raw);
    else if (/^0[xX][0-9a-fA-F]+$/.test(raw)) mark = parseInt(raw, 16);
    if (!Number.isSafeInteger(mark) || mark < 0 || mark > 0xffffffff)
      return fail(`FwMark must be a non-negative integer, got ${raw}`);
    if (mark !== 0)
      return fail(
        'FwMark is not supported: Prohod marks tunnel sockets with its own bypass mark',
      );
  }

  let hasAmnezia = false;
  for (const key of Object.keys(iface)) {
    if (key.startsWith('int:') || key.startsWith('range:')) {
      hasAmnezia = true;
      const value = iface[key];
      const label = key.slice(key.indexOf(':') + 1);
      if (key.startsWith('int:')) {
        if (uintText(value, 2147483647) === undefined)
          return fail(`${label} must be a whole number from 0 to 2147483647`);
      } else if (!checkRange(value)) {
        return fail(`${label}: expected uint32 integer or N-M with N <= M`);
      }
    } else if (key.startsWith('packet:')) {
      hasAmnezia = true;
      const value = iface[key];
      if (
        !value.trim() ||
        value.length > MAX_I_VALUE_LEN ||
        hasControlChars(value)
      )
        return fail(
          `${key.slice(7)} packet description must be non-empty, at most ${MAX_I_VALUE_LEN} characters, without control characters`,
        );
    } else if (key.startsWith('bool:')) {
      hasAmnezia = true;
      const value = iface[key].toLowerCase();
      if (!['1', 'true', '0', 'false'].includes(value))
        return fail(`${key.slice(5)} must be 1 or 0 (true or false)`);
    } else if (key === 'HeaderProtectionKey') {
      hasAmnezia = true;
      if (!decodeKey32(iface[key]))
        return fail('HeaderProtectionKey must be 32 bytes in base64');
    }
  }

  for (let i = 0; i < peerValues.length; i++) {
    const values = peerValues[i];
    const number = i + 1;
    if (!decodeKey32(values.PublicKey || ''))
      return fail(`Peer ${number}: PublicKey must be 32 bytes in base64`);
    if (values.PresharedKey && !decodeKey32(values.PresharedKey))
      return fail(`Peer ${number}: PresharedKey must be 32 bytes in base64`);
    if (!splitEndpoint(values.Endpoint || ''))
      return fail(
        `Peer ${number}: Endpoint must be host:port or [IPv6]:port with port 1-65535`,
      );
    if (!normalizePrefixes(values.AllowedIPs || '', '0.0.0.0/0', false))
      return fail(`Peer ${number}: AllowedIPs has an invalid IP or prefix`);
    if (
      values.PersistentKeepalive !== undefined &&
      !checkRange(values.PersistentKeepalive)
    )
      return fail(
        `Peer ${number}: PersistentKeepalive must be a uint32 or N-M range`,
      );
    if (values.Reserved !== undefined) {
      const parts = values.Reserved.split(',').map((part) => part.trim());
      if (
        parts.length !== 3 ||
        parts.some((p) => uintText(p, 255) === undefined)
      )
        return fail(`Peer ${number}: Reserved must be three bytes 0-255`);
    }
  }

  return {
    ok: true,
    summary: { peerCount, hasAmnezia, addresses },
  };
}
