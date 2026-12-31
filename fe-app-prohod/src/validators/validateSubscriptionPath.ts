import { ValidationResult } from './types';

// Local subscription files live in these two directories so a URL field cannot read
// /etc/shadow or another service's files (model.ValidateLocalPath on the router).
export const LOCAL_SUBSCRIPTION_PREFIXES = [
  '/etc/prohod/',
  '/etc/subscriptions/',
];

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) < 32) return true;
  }
  return false;
}

export function validateSubscriptionPath(value: string): ValidationResult {
  const text = String(value ?? '').trim();
  if (!text || hasControlChars(text) || text.length > 1024) {
    return {
      valid: false,
      message: _('A local subscription path must be a single-line file path'),
    };
  }
  const segments = text.split('/');
  if (
    !text.startsWith('/') ||
    segments
      .slice(1)
      .some((part) => part === '' || part === '.' || part === '..')
  ) {
    return {
      valid: false,
      message: _(
        'The local subscription path is not a clean absolute file path',
      ),
    };
  }
  if (!LOCAL_SUBSCRIPTION_PREFIXES.some((prefix) => text.startsWith(prefix))) {
    return {
      valid: false,
      message: _(
        'A local subscription file must be inside /etc/prohod/ or /etc/subscriptions/',
      ),
    };
  }
  return { valid: true, message: _('Valid') };
}

// validateSubscriptionUrl checks a subscription address of either kind: an http(s) URL
// with a host or a local file path in one of the allowed directories
export function validateSubscriptionUrl(value: string): ValidationResult {
  const text = String(value ?? '').trim();
  if (text.startsWith('/')) return validateSubscriptionPath(text);
  if (!text || /\s/.test(text)) {
    return {
      valid: false,
      message: _('An address of HTTP or HTTPS is expected'),
    };
  }
  try {
    const address = new URL(text);
    if (
      (address.protocol === 'https:' || address.protocol === 'http:') &&
      address.hostname
    ) {
      return { valid: true, message: _('Valid') };
    }
  } catch (_e) {
    // fall through to the message below
  }
  return {
    valid: false,
    message: _('An address of HTTP or HTTPS is expected'),
  };
}
