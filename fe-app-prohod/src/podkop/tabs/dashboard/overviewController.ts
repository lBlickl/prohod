import type { Prohod } from '../../types';
import { ProhodShellMethods } from '../../methods';
import {
  buildConflictView,
  buildStatusCells,
  pickOverviewAction,
} from './helpers/overviewModel';
import { parseWireGuardConfText } from '../../tunnelConf';
import {
  classifyQuickInput,
  planQuickAdd,
  presetExplanation,
  type QuickPreset,
} from '../../quickAddSource';
import { pageActions } from './pageActions';

interface UCIReadWrite {
  sections: (
    conf: string,
    type?: string,
  ) => Array<Record<string, unknown> & { '.name': string; '.type': string }>;
  add: (conf: string, type: string, name?: string) => string;
  set: (conf: string, sid: string, opt: string, val: unknown) => void;
  unset: (conf: string, sid: string, opt?: string) => void;
}

function uciRW(): UCIReadWrite {
  return uci as unknown as UCIReadWrite;
}

function settleWithin<T>(
  promise: Promise<T>,
  ms: number,
  fallback: T,
): Promise<T> {
  return new Promise<T>((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    promise
      .then((value) => resolve(value))
      .catch(() => resolve(fallback))
      .finally(() => clearTimeout(timer));
  });
}

let mounted = false;
let polling = false;
let intervals: Array<ReturnType<typeof setInterval>> = [];

let lastStatus: Prohod.GetStatus | undefined;
let lastSingBox: Prohod.GetSingBoxStatus | undefined;
let lastConflicts: Prohod.PortConflictsReport | null = null;
let lastSwitch: Prohod.ServiceSwitchStatus | null = null;

function setTextIn(id: string, text: string) {
  const node = document.getElementById(id);
  if (node) node.textContent = text;
}

function statusCardSection(id: string, renderedChildren: Array<Node | string>) {
  return E(
    'div',
    {
      id,
      class: 'cbi-section',
      style: 'padding: 12px; margin-bottom: 12px; border-radius: 6px;',
    },
    renderedChildren,
  );
}

function button(label: string, onClick: () => void, primary = false) {
  return E(
    'button',
    {
      class: 'cbi-button ' + (primary ? 'cbi-button-apply important' : ''),
      type: 'button',
      style: 'margin: 4px 8px 4px 0;',
      click: onClick,
    },
    [label],
  );
}

function renderStatusStrip() {
  const host = document.getElementById('prohod-overview-status');
  if (!host) return;
  const s = lastStatus;
  const cells = buildStatusCells({
    backend: s?.backend,
    enabled: s?.enabled,
    running: s?.running,
    lastCode: s?.last?.code,
    lastMessage: s?.last?.message,
    singBoxDNSConfigured: lastSingBox?.dns_configured,
  });
  const conflictView = buildConflictView(
    lastConflicts,
    lastSwitch,
    Date.now() / 1000,
  );
  const action = pickOverviewAction(
    cells,
    Boolean(lastConflicts && !lastConflicts.clear) &&
      !conflictView.switchActive,
    conflictView.switchActive,
    s?.backend,
  );

  const runPrimary = async () => {
    switch (action.kind) {
      case 'confirm-switch':
        await ProhodShellMethods.serviceSwitch('confirm');
        await refreshOverview();
        return;
      case 'open-conflicts': {
        const target =
          document.getElementById('prohod-conflict-card') ||
          document.getElementById('prohod-overview-quick');
        target?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        return;
      }
      case 'start-service':
        await ProhodShellMethods.start();
        setTimeout(() => void refreshOverview(), 1500);
        return;
      case 'add-server': {
        const input = document.getElementById('prohod-quick-input');
        input?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        input?.focus();
        return;
      }
      case 'open-diagnostics':
        pageActions().openTab('diagnostic');
        return;
    }
  };

  host.replaceChildren(
    statusCardSection('prohod-state-strip', [
      E(
        'div',
        { style: 'display: flex; flex-wrap: wrap; gap: 10px;' },
        cells.map((cell) =>
          E(
            'div',
            {
              class: 'prohod-state-cell',
              'data-state': cell.key,
              style:
                'flex: 1 1 180px; padding: 8px 10px; border: 1px solid rgba(128,128,128,0.35); border-radius: 6px;',
            },
            [
              E('div', { style: 'font-size: 12px; opacity: 0.8;' }, [
                cell.title,
              ]),
              E('div', { style: 'font-weight: bold; margin-top: 4px;' }, [
                cell.text,
              ]),
            ],
          ),
        ),
      ),
      E('div', { style: 'margin-top: 10px;' }, [
        button(action.label, () => void runPrimary(), true),
      ]),
    ]),
  );
}

function openOtherTunnelSettings() {
  const href = Array.from(document.querySelectorAll('a'))
    .map((a) => a.getAttribute('href') || '')
    .find((h) => h.includes('/admin/') && h.includes('tachyon'));
  window.location.href = href || L.url('admin/services/tachyon');
}

function askStartSafeSwitch() {
  ui.showModal(
    [_('Safe switch from another tunnel to Prohod')],
    [
      E('p', {}, [
        _(
          'The other tunnel (Tachyon) will be stopped and Prohod will apply its current settings.',
        ),
      ]),
      E('p', {}, [
        _(
          'A timer of 60 seconds starts on the router. Press "Keep Prohod" in this panel to keep it and turn off Tachyon autostart. If you do not confirm, or close the page, the previous tunnel starts again automatically after 60 seconds.',
        ),
      ]),
      E('p', {}, [
        _(
          'Before switching, make sure Prohod already has working servers; otherwise Prohod stays idle and only the auto-return will bring the other tunnel back.',
        ),
      ]),
      E('div', { class: 'right', style: 'margin-top: 12px;' }, [
        button(_('Cancel'), () => ui.hideModal()),
        button(
          _('Stop the other tunnel and start Prohod'),
          () => {
            ui.hideModal();
            void (async () => {
              await ProhodShellMethods.serviceSwitch('start', 60);
              await refreshOverview();
            })();
          },
          true,
        ),
      ]),
    ],
  );
}

function renderConflictCard() {
  const host = document.getElementById('prohod-overview-conflict');
  if (!host) return;
  const view = buildConflictView(lastConflicts, lastSwitch, Date.now() / 1000);
  if (!view.visible) {
    host.replaceChildren();
    return;
  }

  const controls: Array<Node | string> = [];
  if (view.switchActive) {
    controls.push(
      E('div', { style: 'margin: 8px 0; font-weight: bold;' }, [
        _('Time until automatic return: '),
        E('span', { id: 'prohod-switch-left' }, [String(view.leftSec) + ' s']),
      ]),
    );
  }
  if (view.canOpenTachyon) {
    controls.push(button(_('Open Tachyon settings'), openOtherTunnelSettings));
  }
  if (view.canSwitch) {
    controls.push(
      button(
        _('Stop the other tunnel and start Prohod (60 s auto-return)'),
        askStartSafeSwitch,
        true,
      ),
    );
  }
  if (view.switchActive) {
    controls.push(
      button(
        _('Keep Prohod (confirm)'),
        () => {
          void (async () => {
            await ProhodShellMethods.serviceSwitch('confirm');
            await refreshOverview();
          })();
        },
        true,
      ),
      button(_('Return the previous tunnel now'), () => {
        void (async () => {
          await ProhodShellMethods.serviceSwitch('cancel');
          await refreshOverview();
        })();
      }),
    );
  }

  host.replaceChildren(
    E(
      'div',
      {
        id: 'prohod-conflict-card',
        class: 'cbi-section',
        style:
          view.switchActive || view.tone !== 'notice'
            ? 'padding: 12px; margin-bottom: 12px; border-left: 4px solid #e0a800;'
            : 'padding: 10px; margin-bottom: 12px;',
      },
      [
        E('b', {}, [view.title]),
        ...view.lines.map((line) =>
          E('p', { style: 'margin: 6px 0 0 0;' }, [line]),
        ),
        view.lastResultText && view.title !== view.lastResultText
          ? E('p', { style: 'margin: 6px 0 0 0; opacity: 0.85;' }, [
              view.lastResultText,
            ])
          : '',
        controls.length
          ? E('div', { style: 'margin-top: 8px;' }, [...controls])
          : '',
      ].filter(Boolean) as Array<Node | string>,
    ),
  );
}

function updatePresetControls(preset: QuickPreset) {
  setTextIn('prohod-quick-hint', presetExplanation(preset));
  const labels: Record<QuickPreset, string> = {
    listed: _(
      'Own domains to add to the lists (optional, separated by spaces or commas)',
    ),
    custom: _(
      'Domains for this rule (required, separated by spaces or commas)',
    ),
    ports: _(
      'Destination ports for this rule (required: for example 443, 8000-9000)',
    ),
  };
  setTextIn('prohod-quick-extra-label', labels[preset]);
  const extra = document.getElementById(
    'prohod-quick-extra',
  ) as HTMLInputElement | null;
  if (extra) {
    extra.placeholder =
      preset === 'ports' ? '443, 8000-9000' : 'example.com, sub.example.org';
  }
}

function showQuickResult(text: string) {
  setTextIn('prohod-quick-result', text);
}

async function checkQuickInput() {
  const input = document.getElementById(
    'prohod-quick-input',
  ) as HTMLTextAreaElement | null;
  const classified = classifyQuickInput(input?.value || '');
  if (!classified.ok) {
    showQuickResult(_('Cannot use this input:') + ' ' + classified.error);
    return;
  }
  const { spec } = classified;
  if (spec.kind === 'tunnel' && spec.tunnelConf) {
    const parsed = parseWireGuardConfText(spec.tunnelConf);
    showQuickResult(
      parsed.ok
        ? _('Profile is valid: %d peer(s), %s, addresses %s').format(
            parsed.summary.peerCount,
            parsed.summary.hasAmnezia ? 'AmneziaWG' : 'WireGuard',
            parsed.summary.addresses.join(', '),
          )
        : _('Profile invalid: ') + parsed.error,
    );
    return;
  }
  if (spec.kind === 'links' && spec.links) {
    showQuickResult(_('Checking links in the engine…'));
    const reply = await ProhodShellMethods.checkLinks(spec.links);
    if (!reply.success || !Array.isArray(reply.data)) {
      showQuickResult(
        _('Engine did not answer the link check') +
          ': ' +
          String(reply.error || ''),
      );
      return;
    }
    const lines = reply.data.map((item) =>
      item.ok
        ? _('OK: ') + (item.name || _('server link'))
        : _('Refused: ') + (item.error || ''),
    );
    const okCount = reply.data.filter((item) => item.ok).length;
    showQuickResult(
      _('Links accepted by the engine: %d of %d').format(
        okCount,
        reply.data.length,
      ) +
        '\n' +
        lines.join('\n'),
    );
    return;
  }
  showQuickResult(
    _(
      'Input recognized: %s. It can be added; the subscription list will be downloaded on apply.',
    ).format(spec.title),
  );
}

async function applyQuickAddToUCI() {
  const input = document.getElementById(
    'prohod-quick-input',
  ) as HTMLTextAreaElement | null;
  const presetSelect = document.getElementById(
    'prohod-quick-preset',
  ) as HTMLSelectElement | null;
  const extraInput = document.getElementById(
    'prohod-quick-extra',
  ) as HTMLInputElement | null;
  const preset = (presetSelect?.value || 'listed') as QuickPreset;
  const classified = classifyQuickInput(input?.value || '');
  if (!classified.ok) {
    showQuickResult(_('Cannot use this input:') + ' ' + classified.error);
    return;
  }
  const sections = uciRW().sections('svoboda', 'section');
  const sources = uciRW().sections('svoboda', 'source');
  const members = uciRW().sections('svoboda', 'member');
  const planned = planQuickAdd({
    spec: classified.spec,
    preset,
    customDomains: preset === 'ports' ? undefined : extraInput?.value,
    customPorts: preset === 'ports' ? extraInput?.value : undefined,
    sections,
    sources,
    members,
  });
  if (!planned.ok) {
    showQuickResult(planned.error);
    return;
  }
  const { plan } = planned;
  const u = uciRW();
  const srcSid = u.add('svoboda', 'source');
  for (const [key, value] of Object.entries(plan.sourceFields)) {
    u.set('svoboda', srcSid, key, value);
  }
  const ruleSid = plan.newRule ? u.add('svoboda', 'section') : plan.ruleName;
  for (const opt of plan.ruleUnsets) {
    u.unset('svoboda', ruleSid, opt);
  }
  for (const [key, value] of Object.entries(plan.ruleFields)) {
    u.set('svoboda', ruleSid, key, value);
  }
  for (const row of plan.members) {
    const memberSid = u.add('svoboda', 'member');
    u.set('svoboda', memberSid, 'section', ruleSid);
    u.set('svoboda', memberSid, 'role', row.role);
    u.set('svoboda', memberSid, 'source', srcSid);
  }
  if (input) input.value = '';
  showQuickResult(
    _('Added to the settings and sent to Save & Apply.').format(plan.summary) +
      ' ' +
      _(
        'If validation fails on another field, LuCI will show it and nothing is applied.',
      ),
  );
  const applyBtn = document.querySelector<HTMLButtonElement>(
    '.cbi-page-actions button.cbi-button-apply',
  );
  if (applyBtn) {
    applyBtn.click();
  } else {
    showQuickResult(
      plan.summary + '. ' + _('Press Save & Apply at the bottom of the page.'),
    );
  }
}

function buildQuickCard() {
  const presetOptions = [
    { value: 'listed', text: _('Community lists + optional own domains') },
    { value: 'custom', text: _('Only my domains') },
    { value: 'ports', text: _('Only destination ports') },
  ];
  const select = E(
    'select',
    {
      id: 'prohod-quick-preset',
      class: 'cbi-input-select',
      style: 'width: auto; max-width: 100%; margin: 6px 0;',
      change: (ev: Event) => {
        const value = ((ev.target as HTMLSelectElement)?.value ||
          'listed') as QuickPreset;
        updatePresetControls(value);
      },
    },
    presetOptions.map((opt) => E('option', { value: opt.value }, [opt.text])),
  ) as HTMLSelectElement;
  select.value = 'listed';

  const extraLabel = E(
    'div',
    {
      id: 'prohod-quick-extra-label',
      style: 'margin-top: 6px; font-size: 13px;',
    },
    [
      _(
        'Own domains to add to the lists (optional, separated by spaces or commas)',
      ),
    ],
  );

  const card = E(
    'div',
    {
      id: 'prohod-overview-quick',
      class: 'cbi-section',
      style: 'padding: 12px; margin-bottom: 12px; border-radius: 6px;',
    },
    [
      E('h4', { style: 'margin: 0 0 6px 0;' }, [
        _('Add a server or subscription right here'),
      ]),
      E('p', { style: 'margin: 0 0 6px 0; opacity: 0.85;' }, [
        _(
          'Paste an https:// subscription address, proxy links (vless, ss, trojan, tt, mieru…), outbound JSON or a WireGuard/AmneziaWG .conf profile. If the main rule has no servers yet, the new source goes into it with the preset below; otherwise a separate new rule is created.',
        ),
      ]),
      E('textarea', {
        id: 'prohod-quick-input',
        rows: 4,
        style: 'width: 100%; font-family: monospace; margin: 4px 0;',
        placeholder: _(
          'Example: https://provider.example/sub/…  or  vless://…  or  [Interface]… (.conf)',
        ),
      }),
      E('div', { style: 'margin-top: 4px;' }, [select]),
      E(
        'div',
        {
          id: 'prohod-quick-hint',
          style: 'font-size: 13px; opacity: 0.85; margin: 4px 0 8px 0;',
        },
        [presetExplanation('listed')],
      ),
      extraLabel,
      E('input', {
        id: 'prohod-quick-extra',
        type: 'text',
        style: 'width: 100%; max-width: 560px;',
        placeholder: 'example.com, sub.example.org',
      }),
      E('div', { style: 'margin-top: 10px;' }, [
        button(_('Check input'), () => void checkQuickInput()),
        button(_('Add and apply'), () => void applyQuickAddToUCI(), true),
      ]),
      E(
        'pre',
        {
          id: 'prohod-quick-result',
          style:
            'white-space: pre-wrap; margin: 8px 0 0 0; min-height: 0; border: none; background: transparent; padding: 0;',
        },
        [''],
      ),
    ],
  ) as HTMLElement;
  updatePresetControls('listed');
  return card;
}

async function refreshOverview() {
  if (!mounted || polling) return;
  polling = true;
  try {
    const [statusReply, singBoxReply, conflictsReply, switchReply] =
      await Promise.all([
        settleWithin(ProhodShellMethods.getStatus(), 7000, undefined),
        settleWithin(ProhodShellMethods.getSingBoxStatus(), 7000, undefined),
        settleWithin(ProhodShellMethods.serviceConflicts(), 7000, {
          success: false,
        } as { success: boolean; data?: Prohod.PortConflictsReport }),
        settleWithin(ProhodShellMethods.serviceSwitchStatus(), 7000, {
          success: false,
        } as { success: boolean; data?: Prohod.ServiceSwitchStatus }),
      ]);
    if (!mounted) return;
    if (statusReply?.success && statusReply.data) lastStatus = statusReply.data;
    if (singBoxReply?.success && singBoxReply.data)
      lastSingBox = singBoxReply.data;
    if (conflictsReply.success && conflictsReply.data)
      lastConflicts = conflictsReply.data;
    if (switchReply.success && switchReply.data) lastSwitch = switchReply.data;
    renderStatusStrip();
    renderConflictCard();
  } finally {
    polling = false;
  }
}

export function mountOverview() {
  if (mounted || typeof E !== 'function') return;
  const container = document.getElementById('dashboard-overview');
  if (!container) return;
  mounted = true;
  lastConflicts = null;
  lastSwitch = null;
  container.replaceChildren(
    E('div', {}, [
      E('div', { id: 'prohod-overview-status' }),
      E('div', { id: 'prohod-overview-conflict' }),
      buildQuickCard(),
    ]),
  );
  void refreshOverview();
  intervals.push(setInterval(() => void refreshOverview(), 5000));
  intervals.push(
    setInterval(() => {
      if (!mounted || !lastSwitch?.active) return;
      const left = Math.max(
        0,
        Math.ceil(lastSwitch.expires_at - Date.now() / 1000),
      );
      setTextIn('prohod-switch-left', String(left) + ' s');
    }, 1000),
  );
}

export function unmountOverview() {
  mounted = false;
  polling = false;
  for (const timer of intervals) clearInterval(timer);
  intervals = [];
}
