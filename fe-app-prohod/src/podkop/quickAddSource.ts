import { detectPasted } from './sources';
import { parseWireGuardConfText } from './tunnelConf';
import { normalizePorts } from '../validators/validatePorts';
import { cleanDomain } from '../helpers/cleanDomain';

export type QuickPreset = 'listed' | 'custom' | 'ports';

export interface QuickSourceSpec {
  kind: 'subscription' | 'links' | 'json' | 'tunnel';
  url?: string;
  links?: string[];
  json?: string;
  tunnelConf?: string;
  title: string;
}

export type ClassifiedInput =
  | { ok: true; spec: QuickSourceSpec }
  | { ok: false; error: string };

export function classifyQuickInput(text: string): ClassifiedInput {
  const trimmed = String(text ?? '').trim();
  if (!trimmed)
    return {
      ok: false,
      error: _(
        'Paste a subscription URL, a proxy link or a WireGuard/AWG .conf profile first',
      ),
    };

  if (trimmed.startsWith('[') || /^\s*\[interface\]/i.test(trimmed)) {
    const parsed = parseWireGuardConfText(trimmed);
    if (!parsed.ok) {
      return {
        ok: false,
        error: _('WireGuard/AWG .conf profile is invalid: %s').format(
          parsed.error,
        ),
      };
    }
    const { peerCount, hasAmnezia } = parsed.summary;
    return {
      ok: true,
      spec: {
        kind: 'tunnel',
        tunnelConf: trimmed,
        title: _('WireGuard/AWG tunnel (%s, %d peer(s))').format(
          hasAmnezia ? 'AmneziaWG' : 'WireGuard',
          peerCount,
        ),
      },
    };
  }

  const detected = detectPasted(trimmed);
  if (detected.kind === 'subscription' && detected.url) {
    return {
      ok: true,
      spec: {
        kind: 'subscription',
        url: detected.url,
        title: _('Subscription: %s').format(detected.title),
      },
    };
  }
  if (detected.kind === 'links' && detected.links?.length) {
    return {
      ok: true,
      spec: {
        kind: 'links',
        links: detected.links,
        title: _('Links: %d server(s)').format(detected.links.length),
      },
    };
  }
  if (detected.kind === 'json' && detected.json) {
    return {
      ok: true,
      spec: { kind: 'json', json: detected.json, title: _('Outbound JSON') },
    };
  }
  return {
    ok: false,
    error:
      [detected.title, detected.note].filter(Boolean).join(' — ') ||
      _(
        'Unrecognized input: expected an https:// subscription address, proxy links or a .conf profile',
      ),
  };
}

export function presetExplanation(preset: QuickPreset): string {
  switch (preset) {
    case 'listed':
      return _(
        'By community lists and optional own domains. Default lists go through the servers; other traffic keeps the next rules (by default: direct). Keep default community lists or add your domains below.',
      );
    case 'custom':
      return _(
        "Only the domains listed below go through this rule's servers. Community lists are turned off so nothing unexpected is downloaded; other sites go past this rule.",
      );
    case 'ports':
      return _(
        'Only destination ports from your list below are matched (for example 443 or 443, 8443). Other ports go past this rule. A rule with neither domains nor ports takes nothing.',
      );
  }
}

export interface UCIRecord {
  '.name'?: string;
  '.type'?: string;
  [key: string]: unknown;
}

export interface QuickUCIPlan {
  sourceName: string;
  sourceFields: Record<string, unknown>;
  ruleName: string;
  newRule: boolean;
  ruleFields: Record<string, unknown>;
  ruleUnsets: string[];
  members: Array<{ section: string; role: string; source: string }>;
  summary: string;
}

export type QuickPlanResult =
  | { ok: true; plan: QuickUCIPlan }
  | { ok: false; error: string };

function freeName(prefix: string, used: Set<string>): string {
  for (let i = 1; i < 10000; i++) {
    const name = `${prefix}${i}`;
    if (!used.has(name)) return name;
  }
  return `${prefix}${Date.now()}`;
}

function sourceFilledRecord(src: Record<string, unknown> | undefined): boolean {
  if (!src) return false;
  switch (src.type) {
    case 'subscription':
      return Boolean(String(src.url || '').trim());
    case 'links':
      return (
        (Array.isArray(src.link) ? src.link : src.link ? [src.link] : [])
          .length > 0
      );
    case 'json':
      return Boolean(String(src.outbound_json || '').trim());
    case 'tunnel':
      return Boolean(String(src.tunnel_conf || '').trim());
    case 'interface':
      return Boolean(String(src.interface || '').trim());
    default:
      return false;
  }
}

function isDomainToken(text: string): boolean {
  const d = cleanDomain(text.trim())
    .replace(/^\./, '')
    .replace(/\.$/, '')
    .toLowerCase();
  if (!d || (d === text.trim() && !d.includes('.'))) return false;
  return d
    .split('.')
    .every(
      (label) =>
        label &&
        !label.startsWith('-') &&
        !label.endsWith('-') &&
        /^[a-z0-9-]+$/.test(label),
    );
}

function domainLabelFrom(spec: QuickSourceSpec): string {
  if (spec.url) {
    try {
      return new URL(spec.url).hostname;
    } catch {
      return spec.url;
    }
  }
  if (spec.links?.length) {
    const link = spec.links[0];
    const m = link.match(/^[^:]+:\/\/[^@/]*@?([^:/?#]+)/);
    if (m) return m[1];
  }
  return '';
}

export function planQuickAdd(opts: {
  spec: QuickSourceSpec;
  preset: QuickPreset;
  customDomains?: string;
  customPorts?: string;
  sections: UCIRecord[];
  sources: UCIRecord[];
  members: UCIRecord[];
}): QuickPlanResult {
  const { spec, preset } = opts;
  const usedNames = new Set<string>();
  for (const r of [...opts.sections, ...opts.sources, ...opts.members]) {
    if (r['.name']) usedNames.add(String(r['.name']));
  }
  for (const reserved of ['direct', 'block']) usedNames.add(reserved);
  const sourceName = freeName('src', usedNames);

  const sourceFields: Record<string, unknown> =
    spec.kind === 'subscription'
      ? { type: 'subscription', url: spec.url }
      : spec.kind === 'links'
        ? { type: 'links', link: spec.links }
        : spec.kind === 'json'
          ? { type: 'json', outbound_json: spec.json }
          : { type: 'tunnel', tunnel_conf: spec.tunnelConf };

  // Target rule: an existing rule with no working server rows (the fresh-install "main"),
  // else a brand-new rule so an existing configured rule is never silently changed.
  const targetRule: UCIRecord | undefined = opts.sections.find((sec) => {
    if (sec['.type'] !== 'section' || sec['.name'] !== 'main') return false;
    const rows = opts.members.filter(
      (m) => m.section === 'main' && m.role !== 'fallback',
    );
    if (!rows.length) return true;
    const srcByName = new Map(opts.sources.map((s) => [String(s['.name']), s]));
    return rows.every((row) => {
      if (row.source === 'direct' || row.source === 'block') return true;
      return !sourceFilledRecord(srcByName.get(String(row.source)));
    });
  });
  const ruleName = targetRule
    ? String(targetRule['.name'])
    : freeName(
        'rule',
        new Set(opts.sections.map((s) => String(s['.name'])).filter(Boolean)),
      );
  const ruleFields: Record<string, unknown> = {};
  const ruleUnsets: string[] = [];

  if (preset === 'custom') {
    const tokens = String(opts.customDomains || '')
      .split(/[\s,]+/)
      .filter(Boolean);
    const cleaned = Array.from(
      new Set(
        tokens
          .map((t) =>
            cleanDomain(t).replace(/^\./, '').replace(/\.$/, '').toLowerCase(),
          )
          .filter(isDomainToken),
      ),
    );
    if (!tokens.length || !cleaned.length) {
      return {
        ok: false,
        error: _(
          'Preset "Only my domains" needs at least one valid domain (for example example.com)',
        ),
      };
    }
    const invalid = tokens.filter((t) => !isDomainToken(t));
    if (invalid.length) {
      return {
        ok: false,
        error: _('Invalid domain(s): %s').format(
          invalid.slice(0, 5).join(', '),
        ),
      };
    }
    ruleUnsets.push('community_lists');
    ruleFields.user_domain_list_type = 'text';
    ruleFields.user_domains_text = cleaned.join('\n');
    if (opts.customPorts && String(opts.customPorts).trim()) {
      const ports = normalizePorts(opts.customPorts);
      if (!ports.length) return { ok: false, error: _('Invalid ports list') };
      ruleFields.ports = ports;
    } else {
      ruleUnsets.push('ports');
    }
  } else if (preset === 'ports') {
    const ports = normalizePorts(opts.customPorts);
    if (!ports.length) {
      return {
        ok: false,
        error: _(
          'Preset "Only ports" needs valid ports or ranges, for example 443 or 443, 8000-9000',
        ),
      };
    }
    ruleUnsets.push('community_lists', 'user_domains_text', 'user_domains');
    ruleFields.user_domain_list_type = 'disabled';
    ruleFields.ports = ports;
  } else {
    // listed preset: keep community lists of an existing rule; give new rules the default list
    // only when the user left own domains empty (otherwise selection is explicit domains too).
    const domains = String(opts.customDomains || '')
      .split(/[\s,]+/)
      .filter(Boolean)
      .map((t) => cleanDomain(t).replace(/^\./, ''));
    if (!targetRule) {
      ruleFields.community_lists = ['russia_inside'];
    }
    if (domains.length) {
      ruleFields.user_domain_list_type = 'text';
      ruleFields.user_domains_text = domains.join('\n');
    } else if (!targetRule) {
      ruleFields.user_domain_list_type = 'disabled';
    }
  }

  if (!targetRule) {
    ruleFields.enabled = '1';
    ruleFields.label = domainLabelFrom(spec) || ruleName;
  }

  return {
    ok: true,
    plan: {
      sourceName,
      sourceFields,
      ruleName,
      newRule: !targetRule,
      ruleFields,
      ruleUnsets,
      members: [{ section: ruleName, role: 'server', source: sourceName }],
      summary: _('Source %s added for rule %s').format(sourceName, ruleName),
    },
  };
}
