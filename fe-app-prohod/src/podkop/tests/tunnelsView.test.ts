import { describe, expect, it, vi } from 'vitest';
import { loadView } from './viewHarness';
import { parseWireGuardConfText } from '../tunnelConf';
import { sourceAutoLabel, sourceFilled, sourceKind } from '../sources';

function key(fill: number): string {
  const bytes = new Uint8Array(32).fill(fill);
  let binary = '';
  bytes.forEach((b) => (binary += String.fromCharCode(b)));
  return globalThis.btoa(binary);
}

const GOOD_CONF =
  '[Interface]\nPrivateKey = ' +
  key(1) +
  '\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = ' +
  key(2) +
  '\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n';

type AnyFn = (...args: unknown[]) => unknown;

const SETTINGS: Record<string, Record<string, unknown>> = {
  sub1: {
    '.type': 'source',
    type: 'subscription',
    label: 'Provider',
    url: 'https://sub.example/1',
  },
  wg1: {
    '.type': 'source',
    type: 'tunnel',
    label: 'WG One',
    tunnel_conf: GOOD_CONF,
  },
  wg2: {
    '.type': 'source',
    type: 'tunnel',
    label: 'WG Two',
    tunnel_conf: GOOD_CONF,
  },
  wan: {
    '.type': 'source',
    type: 'interface',
    label: 'WAN',
    interface: 'eth1',
  },
  rule1: { '.type': 'section', label: 'Main' },
  m1: { '.type': 'member', section: 'rule1', source: 'wg1', via: 'wg2' },
};

async function tunnelsView(
  settings: Record<string, Record<string, unknown>> = SETTINGS,
) {
  const view = loadView('tunnels.js', structuredClone(settings));
  view.exports.createTunnelsContent(view.section);
  await view.section.loadOptions('wg1');
  return view;
}

function callOption(
  option: unknown,
  method: string,
  ...args: unknown[]
): unknown {
  return (option as { call(name: string, ...a: unknown[]): unknown }).call(
    method,
    ...args,
  );
}

describe('tunnels.js LuCI module', () => {
  it('filters GridSection rows to type === tunnel only', async () => {
    const { section, exports } = await tunnelsView();
    const filter = section.filter as (id: string) => boolean;
    expect(typeof filter).toBe('function');
    expect(filter('wg1')).toBe(true);
    expect(filter('wg2')).toBe(true);
    expect(filter('sub1')).toBe(false);
    expect(filter('wan')).toBe(false);
    expect(filter('missing')).toBe(false);

    const sourceTypeFilter = exports.sourceTypeFilter as (
      value: unknown,
    ) => boolean;
    expect(sourceTypeFilter('tunnel')).toBe(false);
    expect(sourceTypeFilter({ type: 'tunnel' })).toBe(false);
    expect(sourceTypeFilter('subscription')).toBe(true);
    expect(sourceTypeFilter('interface')).toBe(true);
  });

  it('sets type = tunnel on tunnelAdded and on wrapped Add of a new source section', async () => {
    const view = await tunnelsView();
    (view.exports.tunnelAdded as AnyFn)('fresh');
    expect(view.uci.get('svoboda', 'fresh', 'type')).toBe('tunnel');

    const custom = await tunnelsView();
    (custom.section as Record<string, unknown>).handleAdd = function () {
      const id = custom.uci.add('svoboda', 'source', 'fromluci');
      custom.uci.set('svoboda', id, 'type', 'subscription');
      return Promise.resolve(id);
    };
    custom.exports.createTunnelsContent(custom.section);
    await (
      custom.section as unknown as { handleAdd(): Promise<unknown> }
    ).handleAdd();
    expect(custom.uci.get('svoboda', 'fromluci', 'type')).toBe('tunnel');
    expect(custom.uci.get('svoboda', 'sub1', 'type')).toBe('subscription');

    const typeOption = view.section.lookup('type');
    expect(typeOption.cfgvalue('wg1')).toBe('tunnel');
    expect(typeOption.load('wg1')).toBe('tunnel');
  });

  it('validates tunnel_conf with the pure TS parser', async () => {
    const { section } = await tunnelsView();
    const conf = section.lookup('tunnel_conf');
    expect(conf.rows).toBe(16);
    expect(callOption(conf, 'validate', 'wg1', GOOD_CONF)).toBe(true);
    expect(callOption(conf, 'validate', 'wg1', '')).toBe(true);
    const hookError = String(
      callOption(
        conf,
        'validate',
        'wg1',
        GOOD_CONF.replace('[Peer]', 'PostUp = sh -c evil\n[Peer]'),
      ),
    );
    expect(hookError).toContain('hooks are not executed');
    const badKey = String(
      callOption(
        conf,
        'validate',
        'wg1',
        GOOD_CONF.replace(key(1), 'not-base64'),
      ),
    );
    expect(badKey).toContain('PrivateKey');
    expect(parseWireGuardConfText(GOOD_CONF).ok).toBe(true);
  });

  it('lists other sources in tunnel_detour, keeps saved unknown values, and rejects self/cycles', async () => {
    const settings: Record<string, Record<string, unknown>> = structuredClone(
      SETTINGS,
    );
    settings.wg1.tunnel_detour = 'missingOld';
    settings.unfilled = {
      '.type': 'source',
      type: 'tunnel',
      label: 'New empty',
    };
    const view = await tunnelsView(settings);
    view.form.ListValue.prototype.renderWidget = () => null;
    const saved = view.section.lookup('tunnel_detour');
    callOption(saved, 'renderWidget', 'wg1', 0, 'missingOld');
    expect(saved.keylist).toContain('');
    expect(saved.keylist).toContain('wg2');
    expect(saved.keylist).toContain('sub1');
    expect(saved.keylist).toContain('wan');
    expect(saved.keylist).not.toContain('wg1');
    expect(saved.keylist).toContain('missingOld');
    expect(saved.vallist).toContain('New empty (not filled)');
    expect(saved.vallist).toContain('missingOld (deleted)');

    expect(callOption(saved, 'validate', 'wg1', '')).toBe(true);
    expect(callOption(saved, 'validate', 'wg1', 'wg1')).not.toBe(true);
    expect(callOption(saved, 'validate', 'wg1', 'missingOld')).not.toBe(true);

    // wg1 -> wg2 and wg2 -> wg1 form a cycle
    settings.wg1.tunnel_detour = 'wg2';
    settings.wg2.tunnel_detour = 'wg1';
    const cycleView = await tunnelsView(settings);
    expect(
      callOption(
        cycleView.section.lookup('tunnel_detour'),
        'validate',
        'wg2',
        'wg1',
      ),
    ).toContain('cycle');
  });

  it('warns on removal when rules or other tunnels reference the tunnel', async () => {
    const settings: Record<string, Record<string, unknown>> = structuredClone(
      SETTINGS,
    );
    settings.wg2.tunnel_detour = 'wg1';
    const view = await tunnelsView(settings);
    const notify = vi.spyOn(view.ui, 'addNotification');
    (view.exports.tunnelRemoved as AnyFn)('wg1');
    expect(notify).toHaveBeenCalledTimes(2);
    (view.exports.tunnelRemoved as AnyFn)('nobody');
    expect(notify).toHaveBeenCalledTimes(2);
  });

  it('integrates tunnel sources into the shared source helpers for member rows', () => {
    const source = { '.name': 'wg1', type: 'tunnel', tunnel_conf: GOOD_CONF };
    expect(sourceKind(source)).toBe('tunnel');
    expect(sourceFilled(source)).toBe(true);
    expect(sourceAutoLabel({ '.name': 'wg1', type: 'tunnel' })).toBe('Tunnel');
    expect(
      sourceFilled({ '.name': 'wg2', type: 'tunnel', tunnel_conf: '  ' }),
    ).toBe(false);
  });
});
