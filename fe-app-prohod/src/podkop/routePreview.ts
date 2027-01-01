import { cleanDomain } from '../helpers/cleanDomain';
import { normalizePorts } from '../validators/validatePorts';

// Pure route-rule preview and overlap checks mirroring the backend's plan/lists.go rules:
// a section with no lists and no ports takes nothing; domain items match as domain_suffix;
// destination ports narrow the rule (AND), different rules match in their order (first wins).

export interface PreviewSection {
  name: string;
  label?: string;
  enabled?: string | boolean;
  community_lists?: string[];
  user_domain_list_type?: string;
  user_domains?: string | string[];
  user_domains_text?: string;
  excluded_domains?: string | string[];
  excluded_domains_text?: string;
  user_subnet_list_type?: string;
  user_subnets?: string | string[];
  user_subnets_text?: string;
  local_domain_lists?: string[];
  local_subnet_lists?: string[];
  remote_domain_lists?: string[];
  remote_subnet_lists?: string[];
  ports?: string[];
  only_devices?: string[];
}

export interface PreviewTarget {
  target: string;
  clientIP?: string;
  port?: number;
}

export interface RuleEvaluation {
  rule: string;
  name: string;
  exit: 'direct' | 'block' | 'servers' | '';
  enabled: boolean;
  matched: boolean;
  winner: boolean;
  partial: boolean;
  reason: string;
}

export interface RouteSimulation {
  target: string;
  clientIP?: string;
  port?: number;
  rules: RuleEvaluation[];
  winner: string | null;
  summary: string;
}

export interface RuleOverlap {
  earlier: string;
  earlierLabel: string;
  later: string;
  laterLabel: string;
  covered: string[];
  totalLater: number;
  full: boolean;
}

function asStringList(value: unknown): string[] {
  if (Array.isArray(value))
    return value.map((item) => String(item ?? '').trim()).filter(Boolean);
  if (value === undefined || value === null) return [];
  const text = String(value).trim();
  return text ? [text] : [];
}

// parseItemsText is plan.parseItems: comments start at // not preceded by :, items split by
// commas or whitespace.
function parseItemsText(text: string): string[] {
  const out: string[] = [];
  for (const rawLine of text.split('\n')) {
    let line = rawLine;
    let from = 0;
    for (;;) {
      const rel = line.indexOf('//', from);
      if (rel < 0) break;
      if (rel === 0 || line[rel - 1] !== ':') {
        line = line.slice(0, rel);
        break;
      }
      from = rel + 2;
    }
    for (const item of line.split(/[\s,]+/)) {
      const trimmed = item.trim();
      if (trimmed) out.push(trimmed);
    }
  }
  return out;
}

function isDomainSuffix(text: string): boolean {
  const clean = text.replace(/^\./, '');
  if (!clean) return false;
  return clean
    .split('.')
    .every(
      (label) =>
        label.length > 0 &&
        !label.startsWith('-') &&
        !label.endsWith('-') &&
        /^[a-z0-9-]+$/.test(label),
    );
}

export function sectionDomainSuffixes(s: PreviewSection): string[] {
  const type = s.user_domain_list_type ?? 'disabled';
  const raw =
    type === 'dynamic'
      ? Array.isArray(s.user_domains)
        ? s.user_domains.join('\n')
        : String(s.user_domains ?? '')
      : type === 'text'
        ? String(s.user_domains_text ?? '')
        : '';
  if (type === 'disabled') return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of parseItemsText(raw)) {
    const d = cleanDomain(item).replace(/^\./, '').replace(/\.$/, '');
    if (isDomainSuffix(d) && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  return out;
}

export function sectionExcludedSuffixes(s: PreviewSection): string[] {
  const items = [
    ...(Array.isArray(s.excluded_domains)
      ? s.excluded_domains.map((item) => String(item ?? '').trim())
      : parseItemsText(String(s.excluded_domains ?? ''))),
    ...parseItemsText(String(s.excluded_domains_text ?? '')),
  ];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const d = cleanDomain(item)
      .replace(/^\.+/, '')
      .replace(/\.$/, '')
      .toLowerCase();
    if (isDomainSuffix(d) && !isIPText(d) && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  return out;
}

export function sectionSubnetCIDRs(s: PreviewSection): string[] {
  const type = s.user_subnet_list_type ?? 'disabled';
  const raw =
    type === 'dynamic'
      ? Array.isArray(s.user_subnets)
        ? s.user_subnets.join('\n')
        : String(s.user_subnets ?? '')
      : type === 'text'
        ? String(s.user_subnets_text ?? '')
        : '';
  if (type === 'disabled') return [];
  const out: string[] = [];
  for (const item of parseItemsText(raw)) {
    if (parseCIDR(item)) out.push(item);
  }
  return out;
}

export function sectionPortRanges(
  s: PreviewSection,
): Array<{ from: number; to: number }> {
  return normalizePorts(s.ports ?? []).map((item) => {
    const [a, b] = item.split('-');
    return { from: Number(a), to: Number(b ?? a) };
  });
}

function parseIPv4(text: string): bigint | null {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseIPv6(text: string): bigint | null {
  if (!text.includes(':') || text.includes('%')) return null;
  let work = text;
  const lastColon = work.lastIndexOf(':');
  const tail = work.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    work = work.slice(0, lastColon + 1) + hi + ':' + lo;
  }
  const doubleSplit = work.split('::');
  if (doubleSplit.length > 2) return null;
  const left = doubleSplit[0] ? doubleSplit[0].split(':').filter(Boolean) : [];
  const right =
    doubleSplit.length === 2 && doubleSplit[1]
      ? doubleSplit[1].split(':').filter(Boolean)
      : [];
  for (const g of [...left, ...right])
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
  let groups: string[];
  if (doubleSplit.length === 1) {
    if (left.length !== 8) return null;
    groups = left;
  } else {
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  }
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(parseInt(g, 16));
  return value;
}

interface ParsedIP {
  version: 4 | 6;
  value: bigint;
  bits: number;
}

function parseIP(text: string): ParsedIP | null {
  const trimmed = String(text || '').trim();
  const v4 = parseIPv4(trimmed);
  if (v4 !== null) return { version: 4, value: v4, bits: 32 };
  const v6 = parseIPv6(trimmed);
  if (v6 !== null) return { version: 6, value: v6, bits: 128 };
  return null;
}

export function isIPText(text: string): boolean {
  return parseIP(text) !== null;
}

function parseCIDR(text: string): {
  version: 4 | 6;
  network: bigint;
  last: bigint;
  prefix: number;
  bits: number;
} | null {
  const [ipPart, prefixPart, extra] = String(text || '')
    .trim()
    .split('/');
  if (extra !== undefined) return null;
  const ip = parseIP(ipPart ?? '');
  if (!ip) return null;
  const prefix = prefixPart === undefined ? ip.bits : Number(prefixPart);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > ip.bits) return null;
  const size = BigInt(ip.bits);
  const p = BigInt(prefix);
  const hostMask = p === size ? 0n : (1n << (size - p)) - 1n;
  const mask = ~hostMask & ((1n << size) - 1n);
  const network = ip.value & mask;
  return {
    version: ip.version,
    network,
    last: network | hostMask,
    prefix,
    bits: ip.bits,
  };
}

export function cidrContains(cidr: string, ipText: string): boolean {
  const cidrData = parseCIDR(cidr);
  const ip = parseIP(ipText);
  if (!cidrData || !ip || cidrData.version !== ip.version) return false;
  return ip.value >= cidrData.network && ip.value <= cidrData.last;
}

function cidrPairOverlap(a: string, b: string): boolean {
  const ca = parseCIDR(a);
  const cb = parseCIDR(b);
  if (!ca || !cb || ca.version !== cb.version) return false;
  return !(ca.last < cb.network || cb.last < ca.network);
}

export function domainMatchesSuffix(
  domain: string,
  suffixes: string[],
): string | null {
  const d = domain.toLowerCase().replace(/\.$/, '');
  for (const suffix of suffixes) {
    if (d === suffix || d.endsWith('.' + suffix)) return suffix;
  }
  return null;
}

interface RuleSelectionInfo {
  suffixes: string[];
  subnets: string[];
  ranges: Array<{ from: number; to: number }>;
  externalDomainLists: number;
  externalSubnetLists: number;
}

function selectionInfo(s: PreviewSection): RuleSelectionInfo {
  const listCount = (v: unknown) => asStringList(v).length;
  return {
    suffixes: sectionDomainSuffixes(s),
    subnets: sectionSubnetCIDRs(s),
    ranges: sectionPortRanges(s),
    externalDomainLists:
      listCount(s.community_lists) +
      listCount(s.local_domain_lists) +
      listCount(s.remote_domain_lists),
    externalSubnetLists:
      listCount(s.local_subnet_lists) + listCount(s.remote_subnet_lists),
  };
}

function hasAnySelection(info: RuleSelectionInfo, s: PreviewSection): boolean {
  // match plan.buildSectionLists: community lists left out still gate an empty section, but
  // the rule's own lists or ports must exist for a selection to exist
  const community = asStringList(s.community_lists).length > 0;
  return (
    info.suffixes.length > 0 ||
    info.subnets.length > 0 ||
    info.ranges.length > 0 ||
    community ||
    info.externalDomainLists > 0 ||
    info.externalSubnetLists > 0
  );
}

function domainSelectorEnabled(
  s: PreviewSection,
  info: RuleSelectionInfo,
): boolean {
  return (
    (s.user_domain_list_type && s.user_domain_list_type !== 'disabled') ||
    info.externalDomainLists > 0
  );
}

function subnetSelectorEnabled(
  s: PreviewSection,
  info: RuleSelectionInfo,
): boolean {
  return (
    (s.user_subnet_list_type && s.user_subnet_list_type !== 'disabled') ||
    info.externalSubnetLists > 0
  );
}

function portInRanges(
  port: number,
  ranges: Array<{ from: number; to: number }>,
): boolean {
  return ranges.some((r) => port >= r.from && port <= r.to);
}

function evaluateSelection(
  s: PreviewSection,
  target: PreviewTarget,
  info: RuleSelectionInfo,
) {
  const notes: string[] = [];
  let matched = false;
  let partial = false;

  const onlyDevices = asStringList(s.only_devices);
  if (onlyDevices.length) {
    if (!target.clientIP || !isIPText(target.clientIP)) {
      return {
        matched: false,
        partial: false,
        reason: _(
          'Rule is only for listed devices; enter a device IP for an exact check',
        ),
      };
    }
    if (!onlyDevices.some((cidr) => cidrContains(cidr, target.clientIP!))) {
      return {
        matched: false,
        partial: false,
        reason: _('Client IP %s is not in the rule devices').format(
          target.clientIP,
        ),
      };
    }
    notes.push(_('client IP allowed'));
  }

  if (
    target.domain &&
    domainMatchesSuffix(target.domain, sectionExcludedSuffixes(s))
  ) {
    return {
      matched: false,
      partial: false,
      reason: _('domain is in the rule exclusions and goes directly'),
    };
  }

  if (!hasAnySelection(info, s)) {
    return {
      matched: false,
      partial: false,
      reason: _('Rule selects nothing: no domains, lists or ports set'),
    };
  }

  const portsOnly =
    !domainSelectorEnabled(s, info) &&
    !subnetSelectorEnabled(s, info) &&
    info.suffixes.length === 0 &&
    info.subnets.length === 0;

  if (target.domain) {
    if (portsOnly) {
      matched = true;
      notes.push(_('ports-only rule matches any domain on the port'));
    } else {
      const hit = domainMatchesSuffix(target.domain, info.suffixes);
      if (hit) {
        matched = true;
        notes.push(_('domain matches suffix %s').format(hit));
      } else if (info.externalDomainLists > 0) {
        partial = true;
        notes.push(
          _(
            'not in typed domains; %d external list(s) not expanded offline',
          ).format(info.externalDomainLists),
        );
      } else {
        notes.push(_('domain does not match the rule domain suffixes'));
      }
    }
  } else if (target.ip) {
    if (portsOnly) {
      matched = true;
      notes.push(_('ports-only rule matches this IP'));
    } else {
      const hit = info.subnets.some((cidr) => cidrContains(cidr, target.ip!));
      if (hit) {
        matched = true;
        notes.push(_('IP is in the rule subnet list'));
      } else if (info.externalSubnetLists > 0) {
        partial = true;
        notes.push(
          _(
            'not in typed subnets; %d external subnet list(s) not expanded offline',
          ).format(info.externalSubnetLists),
        );
      } else {
        notes.push(_('IP is not in the rule subnet lists'));
      }
    }
  }

  if (info.ranges.length) {
    const portsText = info.ranges
      .map((r) => (r.from === r.to ? String(r.from) : `${r.from}-${r.to}`))
      .join(', ');
    if (target.port === undefined) {
      notes.push(
        _('destination port not given (rule ports: %s)').format(portsText),
      );
    } else if (!portInRanges(target.port, info.ranges)) {
      matched = false;
      notes.push(
        _('port %d is outside the rule ports (%s)').format(
          target.port,
          portsText,
        ),
      );
    } else {
      notes.push(_('port matches'));
    }
  }

  if (partial) matched = false;
  return { matched, partial, reason: notes.join('; ') };
}

export function simulateRoute(
  sections: PreviewSection[],
  exits: Record<string, 'direct' | 'block' | 'servers' | ''>,
  targetInput: PreviewTarget,
): RouteSimulation {
  const rawTarget = String(targetInput.target || '').trim();
  const ip = parseIP(rawTarget);
  const domain = ip
    ? undefined
    : cleanDomain(rawTarget).replace(/\.$/, '').toLowerCase();
  const target: { domain?: string; ip?: string } = ip
    ? { ip: rawTarget }
    : { domain };
  const rules: RuleEvaluation[] = [];
  let winner: string | null = null;

  for (const s of sections) {
    const enabled = s.enabled !== false && s.enabled !== '0';
    const exit = exits[s.name] ?? '';
    const name = s.label || s.name;
    if (!enabled) {
      rules.push({
        rule: s.name,
        name,
        exit,
        enabled,
        matched: false,
        winner: false,
        partial: false,
        reason: _('Rule is disabled'),
      });
      continue;
    }
    if (!exit) {
      rules.push({
        rule: s.name,
        name,
        exit,
        enabled,
        matched: false,
        winner: false,
        partial: false,
        reason: _('No exit: no filled server source in rule rows'),
      });
      continue;
    }
    const result = evaluateSelection(
      s,
      { ...target, clientIP: targetInput.clientIP, port: targetInput.port },
      selectionInfo(s),
    );
    const isWinner = !winner && result.matched;
    if (isWinner) winner = s.name;
    rules.push({
      rule: s.name,
      name,
      exit,
      enabled,
      matched: result.matched,
      winner: isWinner,
      partial: result.partial,
      reason: result.reason,
    });
  }

  const exitLabels: Record<string, string> = {
    direct: _('directly'),
    block: _('blocked'),
    servers: _('via rule servers'),
  };
  let summary: string;
  const won = rules.find((r) => r.winner);
  if (won) {
    summary = _('First match: rule “%s” -> %s').format(
      won.name,
      exitLabels[won.exit] || won.exit,
    );
  } else {
    const partials = rules.filter((r) => r.partial);
    summary = partials.length
      ? _(
          'No confirmed inline match; %d rule(s) have external lists not checked offline. Otherwise the query uses the default direct route.',
        ).format(partials.length)
      : _(
          'No rule matches; the query uses the default direct route (past rules).',
        );
  }
  return {
    target: rawTarget,
    clientIP: targetInput.clientIP,
    port: targetInput.port,
    rules,
    winner,
    summary,
  };
}

function portsOverlap(
  a: Array<{ from: number; to: number }>,
  b: Array<{ from: number; to: number }>,
): boolean {
  if (!a.length || !b.length) return true;
  return a.some((ra) => b.some((rb) => ra.from <= rb.to && rb.from <= ra.to));
}

function devicesOverlap(a: string[], b: string[]): boolean {
  if (!a.length || !b.length) return true;
  return a.some((ca) =>
    b.some((cb) => ca.trim() === cb.trim() || cidrPairOverlap(ca, cb)),
  );
}

// ruleOverlaps finds typed domain suffixes of a later rule already covered by an earlier
// enabled rule with a compatible exit, ports and devices. External lists are not compared.
export function ruleOverlaps(
  sections: PreviewSection[],
  exits: Record<string, 'direct' | 'block' | 'servers' | ''>,
): RuleOverlap[] {
  const active = sections.filter(
    (s) =>
      s.enabled !== false && s.enabled !== '0' && (exits[s.name] ?? '') !== '',
  );
  const overlaps: RuleOverlap[] = [];
  for (let i = 0; i < active.length; i++) {
    const a = active[i];
    const ia = selectionInfo(a);
    if (!ia.suffixes.length) continue;
    for (let j = i + 1; j < active.length; j++) {
      const b = active[j];
      const ib = selectionInfo(b);
      if (!ib.suffixes.length) continue;
      if (!portsOverlap(ia.ranges, ib.ranges)) continue;
      if (
        !devicesOverlap(
          asStringList(a.only_devices),
          asStringList(b.only_devices),
        )
      )
        continue;
      const covered = ib.suffixes.filter((d) =>
        Boolean(domainMatchesSuffix(d, ia.suffixes)),
      );
      if (covered.length) {
        overlaps.push({
          earlier: a.name,
          earlierLabel: a.label || a.name,
          later: b.name,
          laterLabel: b.label || b.name,
          covered,
          totalLater: ib.suffixes.length,
          full: covered.length === ib.suffixes.length,
        });
      }
    }
  }
  return overlaps;
}

// ruleMeaningPhrase is one sentence explaining what a rule takes and where it sends it.
export function ruleMeaningPhrase(
  s: PreviewSection,
  exit: 'direct' | 'block' | 'servers' | '',
  firstSourceLabel?: string,
): string {
  if (s.enabled === false || s.enabled === '0') {
    return _('Rule is off');
  }
  const info = selectionInfo(s);
  const parts: string[] = [];
  const community = asStringList(s.community_lists);
  if (community.length) {
    parts.push(
      _('lists: %s').format(
        community.slice(0, 3).join(', ') +
          (community.length > 3 ? ` +${community.length - 3}` : ''),
      ),
    );
  }
  if (info.suffixes.length)
    parts.push(_('domains: %d').format(info.suffixes.length));
  if (info.subnets.length)
    parts.push(_('subnets: %d').format(info.subnets.length));
  if (info.externalDomainLists > community.length || info.externalSubnetLists) {
    parts.push(
      _('external lists: %d').format(
        info.externalDomainLists - community.length + info.externalSubnetLists,
      ),
    );
  }
  if (info.ranges.length) {
    parts.push(
      _('ports %s').format(
        info.ranges
          .map((r) => (r.from === r.to ? String(r.from) : `${r.from}-${r.to}`))
          .join(', '),
      ),
    );
  }

  const exitText =
    exit === 'direct'
      ? _('directly')
      : exit === 'block'
        ? _('blocked')
        : exit === 'servers'
          ? firstSourceLabel
            ? _('via servers (%s)').format(firstSourceLabel)
            : _('via rule servers')
          : _('no exit (no filled server source)');

  const selectionText = parts.length
    ? parts.join(' + ')
    : hasAnySelection(info, s)
      ? _('empty list selection (takes nothing until domains are added)')
      : _('takes nothing: no domains, lists or ports set');

  const devices = asStringList(s.only_devices);
  const deviceSuffix = devices.length
    ? ' · ' + _('only for %d device(s)').format(devices.length)
    : '';
  return `${selectionText} -> ${exitText}${deviceSuffix}`;
}
