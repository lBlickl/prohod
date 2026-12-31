export const SERVER_PROTOCOLS = [
  'vless',
  'trojan',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'vmess',
  'anytls',
  'mixed',
  'http',
  'socks',
  'trusttunnel',
  'mieru',
] as const;

export type ServerProtocol = (typeof SERVER_PROTOCOLS)[number];

// Ports of Prohod itself a VPN server never opens or binds.
export const RESERVED_SERVER_PORTS: readonly number[] = [
  53, 9090, 1602, 1603, 1604, 1605, 1606, 1607, 1608,
];

export interface ServerLinkItem {
  server_name: string;
  server_label: string;
  client_name: string;
  protocol?: string;
  label: string;
  url: string;
  outbound_json: string;
  disabled?: boolean;
  error?: string;
}

export interface LinksSummary {
  total: number;
  ready: number;
  errors: number;
  disabled: number;
}

export function isValidPortNumber(value: unknown): boolean {
  const text = String(value ?? '').trim();
  if (!/^\d+$/.test(text)) return false;
  const port = Number(text);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

// LuCI validators return true or a human-readable error string.
export function validateServerPort(
  value: unknown,
  extraReservedPorts: readonly number[] = [],
): true | string {
  if (!isValidPortNumber(value)) {
    return _('Port must be a whole number from 1 to 65535');
  }
  const port = Number(String(value).trim());
  if (
    RESERVED_SERVER_PORTS.includes(port) ||
    extraReservedPorts.includes(port)
  ) {
    return _(
      'Port %s is reserved by Prohod (DNS, Clash API or transparent proxy)',
    ).format(String(port));
  }
  return true;
}

export function validateServerUsername(value: unknown): true | string {
  const text = String(value ?? '');
  return /^[A-Za-z0-9_.@-]{1,64}$/.test(text)
    ? true
    : _(
        'Login: 1-64 characters from A-Z, a-z, 0-9, dot, underscore, @ or hyphen',
      );
}

export function validateInterfaceName(value: unknown): true | string {
  const text = String(value ?? '');
  return /^[A-Za-z0-9_.:@-]{1,15}$/.test(text)
    ? true
    : _('Interface name: 1-15 characters from A-Z, a-z, 0-9, _ . : @ -');
}

function isValidIPv4(text: string): boolean {
  const parts = text.split('.');
  return (
    parts.length === 4 &&
    parts.every(
      (part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255,
    )
  );
}

function isValidHostname(text: string): boolean {
  if (!text || text.length > 253) return false;
  return text
    .replace(/\.$/, '')
    .split('.')
    .every((label) =>
      /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label),
    );
}

export function validatePublicAddress(
  value: unknown,
  allowEmpty = true,
): true | string {
  let text = String(value ?? '').trim();
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  if (!text) {
    return allowEmpty
      ? true
      : _('Enter the external domain name or IP address clients connect to');
  }
  if (text === '0.0.0.0' || text === '::') {
    return _(
      '0.0.0.0 and :: are wildcard addresses, not the public address of the server',
    );
  }
  if (/^\d+(\.\d+)*$/.test(text)) {
    return isValidIPv4(text)
      ? true
      : _('Enter a valid IPv4 address (each octet 0-255)');
  }
  if (isValidIPv4(text) || isValidHostname(text)) return true;
  // IPv6 literal: hex digits and colons, at least two colons, no brackets/spaces left
  if (
    /^[0-9A-Fa-f:]{2,45}$/.test(text) &&
    (text.match(/:/g) || []).length >= 2
  ) {
    return true;
  }
  return _(
    'Enter a domain name or an IPv4/IPv6 address without scheme, port or path',
  );
}

// Mirrors model.Server.FirewallPorts: the exact TCP/UDP ports opened for a server.
export function serverFirewallTransports(
  protocol: string,
  options: { network?: string; transport?: string } = {},
): ('tcp' | 'udp')[] {
  switch (protocol) {
    case 'hysteria2':
    case 'tuic':
      return ['udp'];
    case 'mieru':
      return [
        String(options.transport || 'TCP').toUpperCase() === 'UDP'
          ? 'udp'
          : 'tcp',
      ];
    case 'trusttunnel':
      if (options.network === 'udp') return ['udp'];
      if (options.network === 'tcp_udp') return ['tcp', 'udp'];
      return ['tcp'];
    case 'shadowsocks':
      return ['tcp', 'udp'];
    default:
      return ['tcp'];
  }
}

// Parses the answer of prohod run server_links (ExecResult {code,stdout,stderr}) or raw text.
export function parseServerLinksReply(reply: unknown): {
  links: ServerLinkItem[];
  error: string;
} {
  if (reply == null) {
    return {
      links: [],
      error: _('No answer from prohod: is the service running?'),
    };
  }
  let text: string;
  if (typeof reply === 'string') {
    text = reply;
  } else if (typeof reply === 'object') {
    const record = reply as Record<string, unknown>;
    if (typeof record.code === 'number' && record.code !== 0) {
      const stderr = String(record.stderr || '').trim();
      return {
        links: [],
        error:
          stderr ||
          _('prohod server_links failed (code %s)').format(String(record.code)),
      };
    }
    if (Array.isArray(record)) {
      return normalizeLinks(record);
    }
    text = String(record.stdout ?? '');
  } else {
    return { links: [], error: _('Unexpected answer of prohod server_links') };
  }
  if (!text.trim()) {
    return { links: [], error: _('Empty answer from prohod server_links') };
  }
  try {
    const parsed = JSON.parse(text) as unknown;
    if (!Array.isArray(parsed)) {
      return {
        links: [],
        error: _('prohod server_links did not return a list'),
      };
    }
    return normalizeLinks(parsed);
  } catch (_err) {
    return {
      links: [],
      error: _('Could not read links JSON returned by prohod'),
    };
  }
}

function normalizeLinks(items: unknown[]): {
  links: ServerLinkItem[];
  error: string;
} {
  const links: ServerLinkItem[] = items.map((raw) => {
    const r = (raw && typeof raw === 'object' ? raw : {}) as Record<
      string,
      unknown
    >;
    return {
      server_name: String(r.server_name ?? ''),
      server_label: String(r.server_label ?? ''),
      client_name: String(r.client_name ?? ''),
      protocol: r.protocol == null ? undefined : String(r.protocol),
      label: String(r.label ?? ''),
      url: String(r.url ?? ''),
      outbound_json: String(r.outbound_json ?? ''),
      disabled: Boolean(r.disabled),
      error: r.error ? String(r.error) : undefined,
    };
  });
  return { links, error: '' };
}

export function summarizeServerLinks(
  links: readonly ServerLinkItem[],
): LinksSummary {
  return {
    total: links.length,
    ready: links.filter(
      (item) => Boolean(item.url) && !item.error && !item.disabled,
    ).length,
    errors: links.filter((item) => Boolean(item.error) || !item.url).length,
    disabled: links.filter((item) => item.disabled).length,
  };
}

// Plain-text export: one URL per line, optional outbound JSON blocks below each URL.
export function formatServerLinksText(
  links: readonly ServerLinkItem[],
  includeJson = false,
): string {
  const blocks: string[] = [];
  for (const item of links) {
    const lines: string[] = [];
    if (item.url) lines.push(item.url);
    else if (item.error)
      lines.push(`# ${item.server_name}/${item.client_name}: ${item.error}`);
    if (includeJson && item.outbound_json) lines.push(item.outbound_json);
    if (lines.length) blocks.push(lines.join('\n'));
  }
  return blocks.length ? blocks.join('\n\n') + '\n' : '';
}

export function serverLinksFileName(serverName?: string): string {
  const safe = String(serverName || '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return safe ? `prohod-server-${safe}.txt` : 'prohod-server-links.txt';
}
