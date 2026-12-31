import { describe, expect, it } from 'vitest';
import {
  validateSubscriptionPath,
  validateSubscriptionUrl,
} from '../validateSubscriptionPath';

describe('validateSubscriptionPath', () => {
  it('accepts files in the two allowed directories', () => {
    expect(validateSubscriptionPath('/etc/prohod/sub.yaml').valid).toBe(true);
    expect(validateSubscriptionPath('/etc/subscriptions/list.json').valid).toBe(
      true,
    );
    expect(
      validateSubscriptionPath('/etc/prohod/nested/my list.txt').valid,
    ).toBe(true);
  });

  it('refuses sensitive, non-clean, relative or non-file paths', () => {
    const bad = [
      '/etc/shadow',
      '/etc/passwd',
      '/root/x',
      '/tmp/sub.yaml',
      '/etc/prohod',
      '/etc/subscriptions',
      '/etc/prohod/',
      '/etc/prohod/../shadow',
      '/etc/prohod/./sub.yaml',
      '/etc/prohod//sub.yaml',
      'etc/prohod/sub.yaml',
      '/etc/subscriptionsx/a',
      '/etc/prohod/a\nb',
      '',
    ];
    for (const item of bad) {
      expect(validateSubscriptionPath(item).valid, item).toBe(false);
    }
  });
});

describe('validateSubscriptionUrl', () => {
  it('accepts http(s) URLs and allowed local paths and rejects other schemes', () => {
    expect(
      validateSubscriptionUrl('https://sub.example.com/api/sub/abc').valid,
    ).toBe(true);
    expect(validateSubscriptionUrl('http://10.0.0.1/sub').valid).toBe(true);
    expect(validateSubscriptionUrl('/etc/prohod/sub.yaml').valid).toBe(true);
    expect(validateSubscriptionUrl('ftp://sub.example.com/list').valid).toBe(
      false,
    );
    expect(validateSubscriptionUrl('not a url').valid).toBe(false);
    expect(validateSubscriptionUrl('/etc/shadow').valid).toBe(false);
  });
});
