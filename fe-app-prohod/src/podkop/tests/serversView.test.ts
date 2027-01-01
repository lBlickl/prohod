import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { loadView, VIEWS, type Settings, type View } from './viewHarness';

const SETTINGS: Settings = {
  settings: { '.type': 'settings', config_version: '2' },
  rule1: { '.type': 'section', label: 'My Rule', enabled: '1' },
  srv1: {
    '.type': 'server',
    label: 'VPN One',
    protocol: 'vless',
    listen_port: '443',
  },
  srv2: { '.type': 'server', label: 'Mixed Box', protocol: 'mixed' },
  cl1: { '.type': 'server_client', server: 'srv1', name: 'alice' },
  cl2: { '.type': 'server_client', server: 'srv2', name: 'bob' },
};

function openServers(
  settings: Settings = SETTINGS,
  before: (v: View) => void = () => undefined,
) {
  const view = loadView('servers.js', structuredClone(settings));
  before(view);
  view.exports.createServersContent(view.section);
  return view;
}

function openClients(settings: Settings = SETTINGS, serverFilter?: string) {
  const view = loadView('servers.js', structuredClone(settings));
  const FakeSectionCtor = view.section.constructor as new (
    map: unknown,
  ) => typeof view.section;
  const section = new FakeSectionCtor(view.map);
  view.exports.createServerClientsContent(section, serverFilter);
  return { view, section };
}

describe('view/prohod/servers.js', () => {
  it('passes node --check and contains no innerHTML or eval', () => {
    const source = readFileSync(join(VIEWS, 'servers.js'), 'utf8');
    expect(source).not.toContain('innerHTML');
    expect(source).not.toContain('outerHTML');
    expect(source).not.toMatch(/\beval\s*\(/);
  });

  it('mounts server tabs and gives every modal field a tab (no astray fields)', () => {
    const tabs: unknown[] = [];
    const view = openServers(SETTINGS, (v) => {
      v.section.tab = (...args: unknown[]) => tabs.push(args);
    });
    expect(tabs.map((t) => (t as string[])[0])).toEqual([
      'basic',
      'security',
      'proto',
      'routing',
    ]);
    for (const field of view.section.children) {
      if (field.modalonly === false) expect(field.tab).toBeUndefined();
      else expect(field.tab).toBeTruthy();
    }
  });

  it('throws on an astray option that would be deleted on save (servers and clients)', () => {
    expect(() =>
      openServers(SETTINGS, (v) => {
        v.section.option(v.form.Value, 'unplanned_field');
      }),
    ).toThrow(/no tab for unplanned_field/);
    const view = loadView('servers.js', structuredClone(SETTINGS));
    expect(() => {
      const section = view.section;
      section.option(view.form.Value, 'stray_client');
      view.exports.createServerClientsContent(section);
    }).toThrow(/no tab for stray_client/);
  });

  it('filters grids to their UCI types and client server parent', () => {
    const view = openServers();
    const filter = view.section.filter as (id: string) => boolean;
    expect(filter('srv1')).toBe(true);
    expect(filter('rule1')).toBe(false);
    expect(filter('missing')).toBe(false);

    const clients = openClients(SETTINGS);
    const clientFilter = clients.section.filter as (id: string) => boolean;
    expect(clientFilter('cl1')).toBe(true);
    expect(clientFilter('srv1')).toBe(false);

    const onlySrv1 = openClients(SETTINGS, 'srv1');
    const filtered = onlySrv1.section.filter as (id: string) => boolean;
    expect(filtered('cl1')).toBe(true);
    expect(filtered('cl2')).toBe(false);

    const parent = clients.section.lookup('server');
    expect(parent.keylist).toEqual(['srv1', 'srv2']);
    expect((parent.vallist as string[])[0]).toContain('VPN One');
  });

  it('defaults new servers to disabled and writes client/server add defaults without clobbering', () => {
    const view = openServers();
    expect(view.section.lookup('enabled').default).toBe('0');

    view.exports.serverAdded('fresh');
    expect(view.uci.get('svoboda', 'fresh', 'enabled')).toBe('0');
    expect(view.uci.get('svoboda', 'fresh', 'protocol')).toBe('vless');
    expect(view.uci.get('svoboda', 'fresh', 'security')).toBe('reality');
    expect(view.uci.get('svoboda', 'fresh', 'open_firewall')).toBe('1');

    view.exports.clientAdded('newcl', 'srv1');
    expect(view.uci.get('svoboda', 'newcl', 'enabled')).toBe('1');
    expect(view.uci.get('svoboda', 'newcl', 'server')).toBe('srv1');

    view.exports.serverAdded('srv2');
    expect(view.uci.get('svoboda', 'srv2', 'protocol')).toBe('mixed');
    expect(view.uci.get('svoboda', 'srv2', 'listen_port')).toBe('443');
  });

  it('sets password widgets and retains/removes hidden fields safely', () => {
    const view = openServers();
    expect(view.section.lookup('reality_private_key').password).toBe(true);
    expect(view.section.lookup('security').retain).toBe(false);
    expect(view.section.lookup('allow_anonymous').retain).toBe(false);
    expect(view.section.lookup('tls_server_name').retain).toBe(true);
    const clients = openClients();
    expect(clients.section.lookup('password').password).toBe(true);
    expect(clients.section.lookup('routing_section').retain).toBe(true);
  });

  it('wires validators to model constraints', () => {
    const view = openServers();
    const port = view.section.lookup('listen_port');
    const validatePort = port.validate as (
      id: string,
      value: unknown,
    ) => true | string;
    expect(validatePort('srv1', '443')).toBe(true);
    expect(validatePort('srv1', '9090')).toBeTypeOf('string');
    expect(validatePort('srv1', 'abc')).toBeTypeOf('string');

    const pub = view.section.lookup('public_address').validate as (
      id: string,
      value: unknown,
    ) => true | string;
    expect(pub('srv1', 'vpn.example.com')).toBe(true);
    expect(pub('srv1', '0.0.0.0')).toBeTypeOf('string');
    expect(pub('srv1', '')).toBe(true);

    const clients = openClients();
    const nameValidate = clients.section.lookup('name').validate as (
      id: string,
      value: unknown,
    ) => true | string;
    expect(nameValidate('cl1', 'alice@home')).toBe(true);
    expect(nameValidate('cl1', 'bad name')).toBe(true); // cl1 belongs to vless srv1
    expect(nameValidate('cl2', 'bad name')).toBeTypeOf('string'); // cl2 belongs to mixed srv2
    expect(nameValidate('cl2', 'good_user')).toBe(true);
  });

  it('opens the links modal and renders labels and errors strictly as text', async () => {
    const showModal = vi.fn();
    const link = {
      server_name: 'srv1',
      server_label: '<script>alert(1)</script>',
      client_name: '<b>alice</b>',
      label: '<script>evil()</script>',
      url: 'vless://uuid@vpn.example.com:443#link',
      outbound_json: '{}',
      disabled: true,
    };
    const linkError = {
      server_name: 'srv1',
      server_label: 'second',
      client_name: 'bob',
      label: 'second',
      url: '',
      outbound_json: '',
      error: 'public_address is not set',
    };
    const ui = { showModal, addNotification: vi.fn(), hideModal: vi.fn() };
    const rpc = {
      declare: () =>
        vi.fn(async () => ({
          code: 0,
          stdout: JSON.stringify([link, linkError]),
          stderr: '',
        })),
    };
    const view = loadView(
      'servers.js',
      structuredClone(SETTINGS),
      {},
      { ui, rpc },
    );

    const handle = view.exports.openLinksModal('srv1') as unknown as {
      load: () => Promise<unknown[]>;
      textArea: { value: string };
      listBox: { textContent: string; descendants: { tag: string }[] };
      status: { textContent: string };
    };
    await handle.load();
    expect(showModal).toHaveBeenCalledTimes(1);
    expect(handle.textArea.value).toContain(
      'vless://uuid@vpn.example.com:443#link',
    );
    expect(handle.listBox.textContent).toContain('<script>evil()</script>');
    expect(handle.listBox.textContent).toContain('public_address is not set');
    expect(
      handle.listBox.descendants.some((node) => node.tag === 'script'),
    ).toBe(false);
    expect(handle.listBox.descendants.some((node) => node.tag === 'b')).toBe(
      false,
    );
    expect(view.exports.formatLinksText([linkError])).toContain(
      '# second: public_address is not set',
    );
  });
});
