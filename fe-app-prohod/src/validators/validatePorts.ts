import { ValidationResult } from './types';

interface PortSpan {
  from: number;
  to: number;
}

// parses one token ("443" or "8000-9000"); the rules match model.NormalizePorts on the router
function parseToken(token: string): PortSpan | null {
  const parts = token.split('-');
  if (parts.length > 2) return null;
  const fromText = parts[0] ?? '';
  const toText = parts.length === 2 ? (parts[1] ?? '') : fromText;
  if (!/^\d+$/.test(fromText) || !/^\d+$/.test(toText)) return null;
  const from = Number(fromText);
  const to = Number(toText);
  if (from < 1 || to > 65535 || from > to) return null;
  return { from, to };
}

function toTokens(value: unknown): { tokens: string[]; ok: boolean } {
  if (value == null || value === '') return { tokens: [], ok: true };
  const values = Array.isArray(value) ? value : [value];
  const tokens: string[] = [];
  for (const item of values) {
    if (typeof item === 'number') {
      tokens.push(String(item));
      continue;
    }
    if (typeof item !== 'string') return { tokens: [], ok: false };
    tokens.push(...item.split(/[\s,]+/).filter(Boolean));
  }
  return { tokens, ok: true };
}

// parsePorts validates and normalizes ports to sorted, merged ranges: overlapping and
// adjacent entries become one range, a one-port range is written as a single port
export function parsePorts(value: unknown): {
  ports: string[];
  error?: string;
} {
  const { tokens, ok } = toTokens(value);
  if (!ok) {
    return { ports: [], error: _('Ports must be numbers or text') };
  }
  if (!tokens.length) return { ports: [] };
  const spans: PortSpan[] = [];
  for (const token of tokens) {
    const span = parseToken(token);
    if (!span) {
      return {
        ports: [],
        error:
          _('Invalid port or range') +
          `: ${token} (${_('expected 443 or 8000-9000, ports 1-65535, start not above end')})`,
      };
    }
    spans.push(span);
  }
  spans.sort((a, b) => a.from - b.from || a.to - b.to);
  const merged: PortSpan[] = [spans[0]!];
  for (const next of spans.slice(1)) {
    const last = merged[merged.length - 1]!;
    if (next.from <= last.to + 1) {
      if (next.to > last.to) last.to = next.to;
      continue;
    }
    merged.push(next);
  }
  return {
    ports: merged.map((span) =>
      span.from === span.to ? String(span.from) : `${span.from}-${span.to}`,
    ),
  };
}

// normalizePorts is the canonical UCI list form ("443", "8000-9000"); invalid input gives []
export function normalizePorts(value: unknown): string[] {
  return parsePorts(value).ports;
}

// validatePorts checks a ports list item or the whole list; an empty list is allowed
// (whether a rule has any conditions at all is told by nothingTaken on the page)
export function validatePorts(value: unknown): ValidationResult {
  const parsed = parsePorts(value);
  return parsed.error
    ? { valid: false, message: parsed.error }
    : { valid: true, message: _('Valid') };
}
