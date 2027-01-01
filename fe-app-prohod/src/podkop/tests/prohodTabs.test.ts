import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import * as constants from '../../constants';
import * as validators from '../../validators';
import * as devices from '../devices';
import * as sources from '../sources';
import * as tunnelConf from '../tunnelConf';
import * as communityLists from '../communityLists';
import * as removeGuard from '../removeGuard';
import { cleanDomain, cleanDomainText } from '../../helpers/cleanDomain';
import { parseValueList } from '../../helpers/parseValueList';
import {
  FakeNode,
  FakeOption,
  FakeSection,
  FakeUci,
  VIEWS,
  fakeForm,
  loadView,
  toArray,
} from './viewHarness';

type AnyFn = (...args: unknown[]) => unknown;

const WG_CONF =
  '[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n';

// Shared LuCI-like module environment for prohod.js and its child view modules: one UCI
// store, one form, one main bundle. Real view modules (tunnels, dnsrules, servers, source)
// are executed; side-effectful main methods are mocked and ubus/network never runs.
function mountPage(settings: Record<string, Record<string, unknown>>) {
  const uci = new FakeUci(settings) as FakeUci & {
    save: () => Promise<void>;
    callLoad: () => Promise<Record<string, unknown>>;
  };
  uci.save = () => Promise.resolve();
  uci.callLoad = () => Promise.resolve({});
  (uci.state as Record<string, unknown>).deletes = {};

  const form = fakeForm() as Record<string, AnyFn>;
  const mainObject: Record<string, unknown> = {
    ...constants,
    ...validators,
    ...devices,
    ...sources,
    ...tunnelConf,
    ...communityLists,
    ...removeGuard,
    cleanDomain,
    cleanDomainText,
    parseValueList,
    ProhodShellMethods: {
      subscriptionStatus: () => Promise.resolve({ success: true, data: [] }),
    },
    CustomProhodMethods: {
      getSingBoxFeatures: () => Promise.resolve([]),
      getCommunityLists: () => Promise.resolve([]),
    },
    DashboardTab: { setPageActions: vi.fn() },
  };
  const main = new Proxy(mainObject, {
    get(target, key: string) {
      if (key in target) return target[key];
      throw new Error(`main.${key} is not faked in prohodTabs.test.ts`);
    },
  });
  const E = (
    tag: string,
    attrs?: Record<string, unknown>,
    children?: unknown,
  ) => new FakeNode(tag, attrs, children);
  const ui = { addNotification: vi.fn() };
  const L = {
    toArray,
    bind: (fn: AnyFn, ...bound: unknown[]) => fn.bind(null, ...bound),
    resolveDefault: (promise: unknown, fallback: unknown) =>
      Promise.resolve(promise).catch(() => fallback),
    dom: { findClassInstance: (node: unknown) => node },
  };

  let renderedRoot: FakeNode | null = null;
  const document = {
    documentElement: { lang: 'en' },
    hidden: false,
    getElementById: () => null,
    querySelector: (selector: string) =>
      renderedRoot ? renderedRoot.querySelector(selector) : null,
  };

  class TestSection {
    map: TestMap;
    sectiontype: string;
    title?: unknown;
    description?: unknown;
    children: FakeOption[] = [];
    filter?: AnyFn;
    hidetitle = false;
    anonymous = true;
    addremove = false;
    sortable = false;
    constructor(
      map: TestMap,
      sectiontype: string,
      title?: unknown,
      description?: unknown,
    ) {
      this.map = map;
      this.sectiontype = sectiontype;
      this.title = title;
      this.description = description;
    }
    option(cls: new (...args: unknown[]) => FakeOption, ...args: unknown[]) {
      const option = new cls(this as unknown as FakeSection, ...args);
      this.children.push(option);
      return option;
    }
    taboption(
      tab: string,
      cls: new (...args: unknown[]) => FakeOption,
      ...args: unknown[]
    ) {
      const option = this.option(cls, ...args);
      (option as Record<string, unknown>).tab = tab;
      return option;
    }
    tab() {}
    cfgsections(): string[] {
      const names = uci
        .sections('svoboda', this.sectiontype)
        .map((item) => item['.name'] as string);
      return this.filter
        ? names.filter((id) => this.filter!.call(this, id))
        : names;
    }
    checkDepends() {}
    load() {
      return Promise.resolve();
    }
    render(): Promise<FakeNode | null> {
      return Promise.resolve(this.renderContents());
    }
    renderContents(): FakeNode {
      return E('div', {
        id: `cbi-svoboda-${this.sectiontype}`,
        class: 'cbi-section cbi-tblsection',
        'data-tab': this.map.tabbed ? this.sectiontype : null,
        'data-tab-title': this.map.tabbed
          ? this.title || this.sectiontype
          : null,
        'data-sectiontype': this.sectiontype,
      });
    }
    getActiveModalMap() {
      return {};
    }
    getPreviousModalMap() {
      return null;
    }
    renderMoreOptionsModal(name: string) {
      (this as unknown as Record<string, unknown>).modalFor = name;
      return Promise.resolve(new FakeNode('div'));
    }
    handleModalSave() {
      return Promise.resolve();
    }
    handleModalCancel() {
      return Promise.resolve();
    }
  }

  class TestGridSection extends TestSection {}
  class TestTypedSection extends TestSection {}

  class TestMap {
    tabbed = false;
    children: TestSection[] = [];
    config = 'svoboda';
    data = uci;
    section(
      cls: new (
        map: TestMap,
        type: string,
        t?: unknown,
        d?: unknown,
      ) => TestSection,
      type: string,
      title?: unknown,
      description?: unknown,
    ) {
      const section = new cls(this, type, title, description);
      this.children.push(section);
      return section;
    }
    checkDepends() {}
    load() {
      return Promise.resolve();
    }
    parse() {
      return Promise.resolve();
    }
    root: FakeNode | null = null;

    renderChildren() {
      return Promise.all(this.children.map((child) => child.render()));
    }

    // Mirrors LuCI CBIMap.renderContents and dom.append: a null inside the child results
    // array becomes a text node without getAttribute, and initTabGroup touches every child.
    renderContents(): Promise<FakeNode> {
      this.root =
        this.root ?? E('div', { id: 'cbi-svoboda', class: 'cbi-map' });
      return this.renderChildren().then((nodes) => {
        const childNodes: unknown[] = nodes.map((item) =>
          item && typeof item.getAttribute === 'function'
            ? item
            : { nodeName: '#text' },
        );
        const menu = E('ul', { class: 'cbi-tabmenu' });
        const panes: FakeNode[] = [];
        for (const node of childNodes) {
          const pane = node as FakeNode;
          const id = pane.getAttribute('data-tab');
          menu.appendChild(
            E(
              'li',
              { 'data-tab': id },
              E('a', { href: '#' }, pane.getAttribute('data-tab-title')),
            ),
          );
          panes.push(pane);
        }
        const tabbed = E('div', { class: 'cbi-map-tabbed' }, panes);
        panes.forEach((pane, index) => {
          pane.setAttribute('data-tab-active', index === 0 ? 'true' : 'false');
        });
        renderedRoot = E('div', { class: 'cbi-map' }, [menu, tabbed]);
        this.root = renderedRoot;
        return renderedRoot;
      });
    }

    render(): Promise<FakeNode> {
      return this.renderContents();
    }
  }
  form.Map = TestMap as unknown as AnyFn;
  form.GridSection = TestGridSection as unknown as AnyFn;
  form.TypedSection = TestTypedSection as unknown as AnyFn;

  const loadModule = (name: string, extra: Record<string, unknown> = {}) => {
    const text = readFileSync(join(VIEWS, name), 'utf8');
    const modules: Record<string, unknown> = {
      form,
      baseclass: { extend: (members: unknown) => members },
      uci,
      ui,
      widgets: { DeviceSelect: form.DeviceSelect },
      main,
      devices: { forRole: () => undefined },
      network: {
        getWANNetworks: () => Promise.resolve([]),
        getHostHints: () => Promise.resolve({}),
        getDevices: () => Promise.resolve([]),
      },
      E,
      _: (text: string) => text,
      L,
      document,
      view: { extend: (entry: unknown) => entry },
      ...extra,
    };
    const run = new Function(...Object.keys(modules), text);
    return run(...Object.values(modules)) as Record<string, AnyFn>;
  };

  const tunnels = loadModule('tunnels.js');
  const dnsrules = loadModule('dnsrules.js');
  const vpnservers = loadModule('servers.js');
  const source = loadModule('source.js');
  const settingsView = { createSettingsContent: vi.fn() };
  const rules = {
    createRulesContent: (section: TestSection) => {
      const opt = section.option(
        form.DynamicList,
        'ports',
        'Destination ports',
      ) as unknown as Record<string, unknown>;
      opt.modalonly = true;
    },
    ruleAdded: vi.fn(),
    ruleRemoved: vi.fn(),
  };
  const bittorrent = { createBitTorrentContent: vi.fn() };
  const diagnostic = { createDiagnosticContent: vi.fn() };
  const dashboard = { createDashboardContent: vi.fn() };

  let applyOptions: Record<string, unknown> = {};
  const createApplyBar = vi.fn((opts: Record<string, unknown>) => {
    applyOptions = opts;
    return E('div', { class: 'apply-bar' });
  });
  const showField = vi.fn();
  Object.assign(mainObject, {
    injectGlobalStyles: vi.fn(),
    keepOrder: vi.fn(),
    coreService: vi.fn(),
    createApplyBar,
    createVersionBar: undefined,
    followNotices: undefined,
    guardRemoval: undefined,
    heldSettings: () => ({}),
    dropUnsaved: () => Promise.resolve(false),
    ruleRowProblems: () => [],
    showSaveProblems: vi.fn(),
    showField,
    sourceLabel: (item: Record<string, unknown>) =>
      String(item.label || item['.name'] || ''),
  });

  const prohod = loadModule('svoboda.js', {
    settings: settingsView,
    source,
    rules,
    tunnels,
    dnsrules,
    vpnservers,
    bittorrent,
    dashboard,
    diagnostic,
    backup: { createBackupContent: () => undefined },
  }) as unknown as {
    onCustomTab: AnyFn;
    onSharedTab: AnyFn;
    render: () => Promise<FakeNode[]>;
  };

  const runPage = async () => {
    const nodes = await prohod.render();
    const root = nodes[nodes.length - 1] as FakeNode;
    renderedRoot = root;
    return { nodes, root, applyOptions };
  };

  return {
    uci,
    form,
    tunnels,
    dnsrules,
    vpnservers,
    source,
    prohod,
    runPage,
    E,
    showField,
    getApplyOptions: () => applyOptions,
    getRenderedRoot: () => renderedRoot,
  };
}

function tabMenuIds(root: FakeNode): string[] {
  const menu = root.querySelector('ul.cbi-tabmenu');
  return (menu?.elements ?? []).map((li) => li.getAttribute('data-tab') ?? '');
}

describe('source.js Servers filter', () => {
  it('excludes tunnel sources and keeps subscriptions', () => {
    const view = loadView(
      'source.js',
      {
        sub1: {
          '.type': 'source',
          type: 'subscription',
          url: 'https://sub.example/a',
        },
        wg1: { '.type': 'source', type: 'tunnel', tunnel_conf: WG_CONF },
      },
      {
        ProhodShellMethods: {
          subscriptionStatus: () =>
            Promise.resolve({ success: true, data: [] }),
        },
      },
    );
    view.exports.createSourceContent(view.section, []);
    const filter = (view.section as Record<string, unknown>).filter as AnyFn;
    expect(filter('sub1')).toBe(true);
    expect(filter('wg1')).toBe(false);
  });
});

describe('onCustomTab wrapper', () => {
  it('sets data-tab/data-tab-title on a single node and preserves sectiontype', async () => {
    const { prohod, E } = mountPage({});
    const grid = {
      sectiontype: 'source',
      renderContents: () =>
        E('div', { 'data-tab': 'source', 'data-tab-title': 'Servers' }),
    };
    prohod.onCustomTab(grid, 'tunnels', 'Tunnels');
    const node = (await (grid.renderContents as AnyFn)()) as FakeNode;
    expect(node.getAttribute('data-tab')).toBe('tunnels');
    expect(node.getAttribute('data-tab-title')).toBe('Tunnels');
    expect(grid.sectiontype).toBe('source');
  });

  it('handles Promise-returning renderContents and array returns', async () => {
    const { prohod, E } = mountPage({});
    const grid = {
      sectiontype: 'source',
      renderContents: () =>
        Promise.resolve([
          E('div', { 'data-tab': 'source' }),
          E('div', { 'data-tab': 'source' }),
        ]),
    };
    prohod.onCustomTab(grid, 'tunnels', 'Tunnels');
    const nodes = (await (grid.renderContents as AnyFn)()) as FakeNode[];
    expect(nodes).toHaveLength(2);
    expect(nodes.map((n) => n.getAttribute('data-tab'))).toEqual([
      'tunnels',
      'tunnels',
    ]);
    expect(grid.sectiontype).toBe('source');
  });
});

describe('prohod.js full page with new tabs', () => {
  const initialSettings = () => ({
    settings: { '.type': 'settings', config_version: '2' },
    sub1: {
      '.type': 'source',
      type: 'subscription',
      url: 'https://sub.example/1',
      label: 'Sub One',
    },
    wg1: {
      '.type': 'source',
      type: 'tunnel',
      label: 'WG One',
      tunnel_conf: WG_CONF,
    },
    rule1: { '.type': 'section', label: 'Rule One', enabled: '1' },
    dns1: { '.type': 'dns_rule', label: 'DNS One', enabled: '1' },
    srv1: {
      '.type': 'server',
      label: 'Srv One',
      protocol: 'vless',
      listen_port: '443',
    },
    cl1: { '.type': 'server_client', server: 'srv1', name: 'alice' },
  });

  it('mounts distinct single tabs in order, keeps pre-existing tab order and filters sources/tunnels', async () => {
    const page = mountPage(initialSettings());
    const { root } = await page.runPage();

    const ids = tabMenuIds(root);
    // one menu item per data-tab, no duplicate vpn or source tabs
    expect(new Set(ids).size).toBe(ids.length);
    // pre-existing six tabs keep their exact relative order
    const preexisting = [
      'source',
      'section',
      'settings',
      'bittorrent',
      'diagnostic',
      'dashboard',
    ];
    expect(ids.filter((id) => preexisting.includes(id))).toEqual(preexisting);
    expect(ids).toEqual([
      'source',
      'tunnels',
      'section',
      'dns_rule',
      'vpn',
      'settings',
      'bittorrent',
      'backup',
      'diagnostic',
      'dashboard',
    ]);

    const tunLi = root.querySelector('ul.cbi-tabmenu li[data-tab="tunnels"] a');
    expect(tunLi).not.toBeNull();
    expect(tunLi!.textContent).toBe('Tunnels');

    // find the Tunnels and Servers sections on map via their rendered panes
    const tabbed = root.querySelector('.cbi-map-tabbed')!;
    const tunnelsPane = tabbed.elements.find(
      (node) => node.getAttribute('data-tab') === 'tunnels',
    )!;
    expect(tunnelsPane.getAttribute('data-tab-title')).toBe('Tunnels');

    // VPN is ONE pane holding both server and server_client grids, neither inner node carrying data-tab
    const vpnPanes = tabbed.elements.filter(
      (node) => node.getAttribute('data-tab') === 'vpn',
    );
    expect(vpnPanes).toHaveLength(1);
    const vpnPane = vpnPanes[0];
    expect(vpnPane.attrs['data-tab-title']).toBe('VPN');
    const innerSections = vpnPane.children.filter(
      (child): child is FakeNode => child instanceof FakeNode,
    );
    expect(innerSections.map((n) => n.attrs['data-sectiontype'])).toEqual([
      'server',
      'server_client',
    ]);
    innerSections.forEach((node) => {
      expect(node.hasAttribute('data-tab')).toBe(false);
      expect(node.hasAttribute('data-tab-title')).toBe(false);
    });
  });

  it('filters cfgsections on mounted sections and stages type=tunnel on Tunnels Add', async () => {
    const page = mountPage(initialSettings());
    // Wrap create*Content on the shared module objects (prohod.js looks them up at render time)
    // to capture the mounted section instances.
    let sourcesSection: { cfgsections: () => string[]; sectiontype: string };
    let tunnelsSection: {
      cfgsections: () => string[];
      sectiontype: string;
      handleAdd: AnyFn;
    };
    const origTunnelsCreate = page.tunnels.createTunnelsContent;
    page.tunnels.createTunnelsContent = (section: typeof tunnelsSection) => {
      origTunnelsCreate(section);
      tunnelsSection = section;
    };
    const origSourceCreate = page.source.createSourceContent;
    page.source.createSourceContent = (
      section: typeof sourcesSection,
      features: unknown,
    ) => {
      origSourceCreate(section, features);
      sourcesSection = section;
    };

    await page.prohod.render();

    expect(sourcesSection!.sectiontype).toBe('source');
    expect(tunnelsSection!.sectiontype).toBe('source');
    expect(sourcesSection!.cfgsections()).toEqual(['sub1']);
    expect(tunnelsSection!.cfgsections()).toEqual(['wg1']);

    // Add on Tunnels via gridSection handleAdd -> freeName("tun") -> tun1, tunnelAdded sets type
    await tunnelsSection!.handleAdd();
    expect(page.uci.get('svoboda', 'tun1', 'type')).toBe('tunnel');
    expect(page.uci.get('svoboda', 'tun1', '.type')).toBe('source');
    // Sources filter keeps excluding the new tunnel
    expect(sourcesSection!.cfgsections()).toEqual(['sub1']);
    expect(tunnelsSection!.cfgsections()).toEqual(['wg1', 'tun1']);
  });

  it('routes tunnel notices to the Tunnels tab and window and ports notices to Rules', async () => {
    const page = mountPage(initialSettings());
    await page.runPage();
    const place = page.getApplyOptions().place as (
      section: string,
      field: string,
    ) => {
      heading: string;
      field: string;
      show: () => Promise<unknown>;
    };

    const tunnelPlace = place('wg1', 'tunnel_conf');
    expect(tunnelPlace.heading).toBe('Tunnels · WG One');
    expect(tunnelPlace.field.length).toBeGreaterThan(0);

    const tunnelLink = page
      .getRenderedRoot()
      .querySelector('ul.cbi-tabmenu li[data-tab="tunnels"] a')!;
    const clickSpy = vi.fn();
    tunnelLink.click = clickSpy;
    await tunnelPlace.show();
    // openWindow("tunnels", ...) clicked the <a> inside li[data-tab="tunnels"]
    expect(clickSpy).toHaveBeenCalledTimes(1);
    expect(page.showField).toHaveBeenCalled();

    const portsPlace = place('rule1', 'ports');
    expect(portsPlace.heading).toBe('Rules · Rule One');
    expect(portsPlace.field).toBe('Destination ports');
  });
});
