import { cleanDomain } from '../helpers/cleanDomain';
import { isIPv6, validateIPV4 } from '../validators/validateIp';
import type { ValidationResult } from '../validators/types';

const ok = (): ValidationResult => ({ valid: true, message: _('Valid') });
const fail = (message: string): ValidationResult => ({ valid: false, message });

const URI_SCHEMES: Record<string, { transport: string; port: number }> = {
  udp: { transport: 'udp', port: 53 },
  tcp: { transport: 'tcp', port: 53 },
  tls: { transport: 'tls', port: 853 },
  dot: { transport: 'tls', port: 853 },
  https: { transport: 'https', port: 443 },
  doh: { transport: 'https', port: 443 },
};

const isIPv6WithZone = (value: string): boolean => {
  const [base] = value.split('%');
  return isIPv6(base);
};

const isIpv4OrIpv6 = (value: string): boolean =>
  validateIPV4(value).valid || isIPv6WithZone(value);

const validPortText = (text: string): boolean => {
  if (!/^\d+$/.test(text)) return false;
  const port = Number(text);
  return port >= 1 && port <= 65535;
};

function splitHostPort(
  authority: string,
): { host: string; port?: string } | null {
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    if (end < 0) return null;
    const host = authority.slice(1, end);
    if (!isIPv6WithZone(host)) return null;
    const rest = authority.slice(end + 1);
    if (rest === '') return { host };
    if (!rest.startsWith(':')) return null;
    return { host, port: rest.slice(1) };
  }
  const colons = authority.split(':').length - 1;
  if (colons === 0) return { host: authority };
  if (colons === 1) {
    const index = authority.indexOf(':');
    return {
      host: authority.slice(0, index),
      port: authority.slice(index + 1),
    };
  }
  if (isIPv6(authority)) return { host: authority };
  return null;
}

export interface ParsedDnsUri {
  transport: string;
  host: string;
  port: number;
  path: string;
}

export function parseDnsUri(
  raw: string,
  defaultType = 'udp',
): { parsed: ParsedDnsUri } | { error: string } {
  const text = (raw ?? '').trim();
  if (!text) return { error: _('DNS server address cannot be empty') };
  if (text.includes('#'))
    return { error: _('A DNS server address cannot contain a # fragment') };
  if (text.includes('@')) {
    return {
      error: _(
        'Login and password (user:password@) are not allowed in a DNS server address',
      ),
    };
  }
  if (/\s/.test(text))
    return { error: _('A DNS server address cannot contain spaces') };

  let transport = '';
  let defaultPort = 0;
  let rest = text;
  const schemeMatch = text.match(/^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/);
  if (schemeMatch) {
    const scheme = schemeMatch[1].toLowerCase();
    if (['quic', 'h3', 'http3'].includes(scheme)) {
      return {
        error: _(
          'QUIC DNS is not included in this build: use udp://, tcp://, tls:// or https://',
        ),
      };
    }
    const found = URI_SCHEMES[scheme];
    if (!found) {
      return {
        error: _(
          'Unsupported DNS scheme. Use udp://, tcp://, tls:// or https://',
        ),
      };
    }
    transport = found.transport;
    defaultPort = found.port;
    rest = schemeMatch[2];
  } else {
    switch (defaultType) {
      case 'udp':
        transport = 'udp';
        defaultPort = 53;
        break;
      case 'tcp':
        transport = 'tcp';
        defaultPort = 53;
        break;
      case 'dot':
      case 'tls':
        transport = 'tls';
        defaultPort = 853;
        break;
      case 'doh':
      case 'https':
        transport = 'https';
        defaultPort = 443;
        break;
      default:
        return { error: _('Unsupported DNS server type') };
    }
  }

  const slash = rest.indexOf('/');
  const authority = slash >= 0 ? rest.slice(0, slash) : rest;
  const path = slash >= 0 ? rest.slice(slash) : '';
  if (path.includes('?')) {
    return {
      error: _(
        'Query parameters (?...) are not supported in DoH URLs by sing-box: use the path without a query',
      ),
    };
  }
  if (path && transport !== 'https') {
    return {
      error: _('A path (/...) is only used for DoH (https://) servers'),
    };
  }

  const hp = splitHostPort(authority);
  if (!hp || !hp.host) return { error: _('Invalid DNS server host or port') };
  if (!isIpv4OrIpv6(hp.host) && !/^[A-Za-z0-9._-]+$/.test(hp.host)) {
    return { error: _('Invalid DNS server host') };
  }
  if (hp.port !== undefined && !validPortText(hp.port)) {
    return { error: _('The port must be a number from 1 to 65535') };
  }
  return {
    parsed: {
      transport,
      host: hp.host,
      port: hp.port === undefined ? defaultPort : Number(hp.port),
      path,
    },
  };
}

export function validateDnsUri(
  value: string,
  defaultType = 'udp',
): ValidationResult {
  const result = parseDnsUri(value, defaultType);
  if ('error' in result) return fail(result.error);
  return ok();
}

export function validateDnsUriList(values: string[]): ValidationResult {
  const list = (values ?? [])
    .map((v) => String(v ?? '').trim())
    .filter(Boolean);
  if (list.length < 1 || list.length > 4) {
    return fail(_('Give from 1 to 4 DNS servers'));
  }
  for (const item of list) {
    const checked = validateDnsUri(item, 'udp');
    if (!checked.valid) return checked;
  }
  return ok();
}

export function validateBootstrapIp(value: string): ValidationResult {
  const result = parseDnsUri(value, 'udp');
  if ('error' in result) {
    if (
      String(value ?? '').includes('://') &&
      !String(value).trim().startsWith('udp://')
    ) {
      return fail(
        _('Bootstrap DNS must be a literal IP address over plain UDP'),
      );
    }
    return fail(result.error);
  }
  const { transport, host, path } = result.parsed;
  if (
    transport !== 'udp' ||
    path ||
    !isIpv4OrIpv6(host) ||
    host.includes('%')
  ) {
    return fail(
      _(
        'Bootstrap DNS must be a literal IPv4 or IPv6 address (no domain name)',
      ),
    );
  }
  if (isIPv6(host) && host.replace(/:/g, '').replace(/^0+/, '') === '1') {
    return fail(_('Bootstrap DNS must not be the router loopback address'));
  }
  if (validateIPV4(host).valid) {
    const first = Number(host.split('.')[0]);
    if (first === 127 || first === 0 || first >= 224) {
      return fail(
        _('Bootstrap DNS must not be a loopback, zero or multicast address'),
      );
    }
  }
  if (host === '::' || host === '0:0:0:0:0:0:0:0') {
    return fail(_('Bootstrap DNS must not be the unspecified address'));
  }
  return ok();
}

export function validateBootstrapList(values: string[]): ValidationResult {
  const list = (values ?? [])
    .map((v) => String(v ?? '').trim())
    .filter(Boolean);
  if (list.length < 1 || list.length > 4) {
    return fail(_('Give from 1 to 4 bootstrap IP addresses'));
  }
  for (const item of list) {
    const checked = validateBootstrapIp(item);
    if (!checked.valid) return checked;
  }
  return ok();
}

export const isDomainSuffix = (text: string): boolean => {
  const value = text.startsWith('.') ? text.slice(1) : text;
  if (!value || value.length > 253) return false;
  return value
    .split('.')
    .every(
      (label) =>
        label.length > 0 &&
        label.length <= 63 &&
        !label.startsWith('-') &&
        !label.endsWith('-') &&
        /^[a-z0-9-]+$/.test(label),
    );
};

export function validateDomainSuffixItem(value: string): ValidationResult {
  const raw = (value ?? '').trim();
  if (!raw || /\s/.test(raw) || raw.includes('://')) {
    return fail(_('Give a domain name, such as example.com or .example.com'));
  }
  const cleaned = cleanDomain(raw).replace(/^\./, '');
  if (!isDomainSuffix(cleaned) || isIpv4OrIpv6(cleaned)) {
    return fail(_('Invalid domain name: %s').format(raw));
  }
  return ok();
}

export function validateDomainListText(text: string): ValidationResult {
  const items: string[] = [];
  for (const rawLine of String(text ?? '').split(/\r?\n/)) {
    let line = rawLine;
    const comment = line.indexOf('//');
    if (comment >= 0 && (comment === 0 || line[comment - 1] !== ':')) {
      line = line.slice(0, comment);
    }
    for (const part of line.split(/[,\s]+/)) {
      if (!part) continue;
      const cleaned = cleanDomain(part).replace(/^\./, '');
      if (isDomainSuffix(cleaned) && !isIpv4OrIpv6(cleaned))
        items.push(cleaned);
    }
  }
  return ok();
}

// hasDomainListItems tells whether a DNS rule form has at least one usable domain in
// user_domains or user_domains_text.
export function hasDomainListItems(list: string[], text: string): boolean {
  for (const item of list ?? []) {
    if (item && validateDomainSuffixItem(item).valid) return true;
  }
  const textValue = String(text ?? '');
  for (const rawLine of textValue.split(/\r?\n/)) {
    let line = rawLine;
    const comment = line.indexOf('//');
    if (comment >= 0 && (comment === 0 || line[comment - 1] !== ':')) {
      line = line.slice(0, comment);
    }
    for (const part of line.split(/[,\s]+/)) {
      if (part && validateDomainSuffixItem(part).valid) return true;
    }
  }
  return false;
}

const MAX_STATIC_LINES = 1000;
const MAX_STATIC_DOMAINS_PER_LINE = 32;

export function validateStaticHostsText(text: string): ValidationResult {
  if (!String(text ?? '').trim()) return ok();
  const domains = new Set<string>();
  let entries = 0;
  const lines = String(text).replace(/\r\n/g, '\n').split('\n');
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex++) {
    const line = lines[lineIndex].split('#')[0];
    const tokens = line.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    entries++;
    if (entries > MAX_STATIC_LINES) {
      return fail(
        _('Static hosts: at most %d lines are allowed').format(
          MAX_STATIC_LINES,
        ),
      );
    }
    const isIpToken = (token: string): boolean =>
      validateIPV4(token).valid || isIPv6(token);
    const checkDomain = (token: string): string | null => {
      if (token.includes('*'))
        return _(
          'Line %d: wildcards (*.) are not supported for static hosts',
        ).format(lineIndex + 1);
      if (isIpToken(token))
        return _('Line %d: %s is an IP address, expected a domain').format(
          lineIndex + 1,
          token,
        );
      const cleaned = cleanDomain(token).replace(/^\./, '');
      if (!isDomainSuffix(cleaned)) {
        return _('Line %d: %s is not a valid domain name').format(
          lineIndex + 1,
          token,
        );
      }
      return null;
    };
    if (isIpToken(tokens[0])) {
      if (tokens.length < 2) {
        return fail(
          _('Line %d: an IP address needs at least one domain after it').format(
            lineIndex + 1,
          ),
        );
      }
      for (const token of tokens.slice(1)) {
        const error = checkDomain(token);
        if (error) return fail(error);
      }
      if (tokens.length - 1 > MAX_STATIC_DOMAINS_PER_LINE) {
        return fail(
          _('Line %d: too many domains on one line (max %d)').format(
            lineIndex + 1,
            MAX_STATIC_DOMAINS_PER_LINE,
          ),
        );
      }
      tokens
        .slice(1)
        .forEach((token) => domains.add(cleanDomain(token).replace(/^\./, '')));
    } else {
      const firstError = checkDomain(tokens[0]);
      if (firstError) return fail(firstError);
      const rest = tokens.slice(1);
      if (rest.length === 0 || rest.some((token) => !isIpToken(token))) {
        return fail(
          _(
            'Line %d: give "domain IP [IP...]" with at least one valid IP address',
          ).format(lineIndex + 1),
        );
      }
      domains.add(cleanDomain(tokens[0]).replace(/^\./, ''));
    }
  }
  if (domains.size > 4000)
    return fail(_('Static hosts: too many domain names'));
  return ok();
}
