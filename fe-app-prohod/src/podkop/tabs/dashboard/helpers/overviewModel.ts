export type OverviewTone = 'success' | 'notice' | 'warning' | 'error';

export interface StatusCell {
  key: 'service' | 'tunnel' | 'dns';
  title: string;
  text: string;
  tone: OverviewTone;
}

export interface StatusCellsInput {
  backend?: boolean;
  enabled?: number;
  running?: boolean;
  lastCode?: string;
  lastMessage?: string;
  singBoxDNSConfigured?: number;
}

export type OverviewActionKind =
  | 'add-server'
  | 'open-conflicts'
  | 'start-service'
  | 'open-diagnostics'
  | 'confirm-switch';

export interface PortConflictItem {
  protocol: string;
  endpoint: string;
  socket: string;
  program: string;
  pid: number;
  holder: string;
}

export interface PortConflictsLike {
  clear: boolean;
  tachyon_present: boolean;
  tachyon_autostart: boolean;
  ports: PortConflictItem[];
  tables: string[];
}

export interface SwitchStateLike {
  active: boolean;
  confirmed: boolean;
  left_s: number;
  started_at: number;
  expires_at: number;
  result: string;
  message?: string;
}

export interface ConflictCardView {
  visible: boolean;
  switchActive: boolean;
  leftSec: number;
  tone: OverviewTone;
  title: string;
  lines: string[];
  lastResultText?: string;
  canSwitch: boolean;
  canOpenTachyon: boolean;
}

export function buildStatusCells(input: StatusCellsInput): StatusCell[] {
  const serviceCell: StatusCell =
    input.backend === false
      ? {
          key: 'service',
          title: _('Svoboda service'),
          text: _('Stopped'),
          tone: 'error',
        }
      : {
          key: 'service',
          title: _('Svoboda service'),
          text: _('Running'),
          tone: 'success',
        };

  let tunnelText = _('Stopped');
  let tunnelTone: OverviewTone = 'notice';
  if (input.running) {
    tunnelText = _('Working (traffic routed)');
    tunnelTone = 'success';
  } else if (input.lastCode === 'empty') {
    tunnelText = _('Idle: no servers yet');
    tunnelTone = 'notice';
  } else if (input.lastCode === 'refused') {
    tunnelText = _('Stopped: settings rejected');
    tunnelTone = 'error';
  } else if (input.lastCode === 'retrying') {
    tunnelText = _('Waiting for retry');
    tunnelTone = 'warning';
  } else if (input.backend === false) {
    tunnelText = _('Not running (service stopped)');
    tunnelTone = 'warning';
  }

  const dnsCell: StatusCell =
    input.singBoxDNSConfigured === 1
      ? {
          key: 'dns',
          title: _('Router DNS'),
          text: _('Routed via Prohod'),
          tone: 'success',
        }
      : {
          key: 'dns',
          title: _('Router DNS'),
          text: _('Normal (router dnsmasq)'),
          tone: 'notice',
        };

  return [
    serviceCell,
    { key: 'tunnel', title: _('Tunnel'), text: tunnelText, tone: tunnelTone },
    dnsCell,
  ];
}

export function pickOverviewAction(
  cells: StatusCell[],
  conflictVisible: boolean,
  switchActive: boolean,
  backend: boolean | undefined,
): { kind: OverviewActionKind; label: string } {
  if (switchActive)
    return { kind: 'confirm-switch', label: _('Keep Prohod (confirm)') };
  if (conflictVisible)
    return { kind: 'open-conflicts', label: _('Resolve conflict') };
  if (backend === false)
    return { kind: 'start-service', label: _('Start Svoboda service') };
  const tunnel = cells.find((c) => c.key === 'tunnel');
  if (tunnel && tunnel.text === _('Idle: no servers yet')) {
    return { kind: 'add-server', label: _('Add the first server') };
  }
  return { kind: 'open-diagnostics', label: _('Check connection') };
}

function humanPortEndpoint(endpoint: string): string {
  const port = endpoint.split(':').pop() || endpoint;
  return port;
}

export function buildConflictView(
  conflicts: PortConflictsLike | null,
  switchState: SwitchStateLike | null,
  nowSec: number,
): ConflictCardView {
  const active = Boolean(switchState?.active);
  const leftSec =
    active && switchState
      ? Math.max(0, Math.ceil(switchState.expires_at - nowSec))
      : 0;

  const lastResultText = (() => {
    switch (switchState?.result) {
      case 'confirmed':
        return _(
          'Previous tunnel confirmed replaced by Prohod; its autostart is off.',
        );
      case 'rolled_back':
        return _(
          'Switch was not confirmed in time: the previous tunnel was started again.',
        );
      case 'failed':
        return _(
          'Prohod could not apply its settings; the previous tunnel was started again.',
        );
      default:
        return undefined;
    }
  })();

  if (active) {
    return {
      visible: true,
      switchActive: true,
      leftSec,
      tone: 'warning',
      title: _(
        'Safe switch in progress: previous tunnel will return in %s s',
      ).format(String(leftSec)),
      lines: [
        _(
          'Prohod was started; the previous tunnel is stopped for now. If it works for you, press "Keep Prohod". Otherwise the router returns to the previous tunnel automatically when the timer ends, even if this page is closed.',
        ),
      ],
      lastResultText,
      canSwitch: false,
      canOpenTachyon: false,
    };
  }

  if (!conflicts || conflicts.clear) {
    return {
      visible: Boolean(lastResultText),
      switchActive: false,
      leftSec: 0,
      tone:
        lastResultText && switchState?.result === 'confirmed'
          ? 'success'
          : 'notice',
      title: lastResultText || _('No port conflicts'),
      lines: [],
      lastResultText,
      canSwitch: false,
      canOpenTachyon: false,
    };
  }

  const uniquePrograms = Array.from(
    new Set(conflicts.ports.map((p) => p.holder)),
  );
  const endpoints = Array.from(
    new Set(conflicts.ports.map((p) => humanPortEndpoint(p.endpoint))),
  ).join(', ');
  const title = conflicts.tachyon_present
    ? _('Blocks Prohod: Tachyon occupies Prohod ports and DNS')
    : _('Another program occupies Prohod ports');

  const lines = [
    _('Occupied endpoints: %s (ports %s)').format(
      uniquePrograms.slice(0, 3).join('; ') || _('a socket without a process'),
      endpoints || '-',
    ),
  ];
  if (conflicts.tables.length) {
    lines.push(
      _('Also active nftables tables of another router tool: %s').format(
        conflicts.tables.join(', '),
      ),
    );
  }
  if (conflicts.tachyon_autostart) {
    lines.push(
      _(
        'Tachyon autostart is enabled: after a router reboot the port conflict will come back unless it is disabled.',
      ),
    );
  }

  return {
    visible: true,
    switchActive: false,
    leftSec: 0,
    tone: 'warning',
    title,
    lines,
    lastResultText,
    canSwitch: true,
    canOpenTachyon: conflicts.tachyon_present,
  };
}
