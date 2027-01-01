import { describe, expect, it } from 'vitest';
import {
  buildConflictView,
  buildStatusCells,
  pickOverviewAction,
} from '../tabs/dashboard/helpers/overviewModel';

describe('overview status cells (item 1)', () => {
  it('separates backend running, idle tunnel and normal DNS clearly', () => {
    const cells = buildStatusCells({
      backend: true,
      enabled: 1,
      running: false,
      lastCode: 'empty',
      singBoxDNSConfigured: 0,
    });
    expect(cells).toHaveLength(3);
    expect(cells[0].text).toBe('Running');
    expect(cells[1].text).toContain('Idle');
    expect(cells[2].text).toContain('Normal');
    const action = pickOverviewAction(cells, false, false, true);
    expect(action.kind).toBe('add-server');
  });

  it('prioritizes conflicts and safe-switch confirm above regular actions', () => {
    const cells = buildStatusCells({ backend: true, running: false });
    expect(pickOverviewAction(cells, true, false, true).kind).toBe(
      'open-conflicts',
    );
    expect(pickOverviewAction(cells, true, true, true).kind).toBe(
      'confirm-switch',
    );
  });
});

describe('conflict card view and timer countdown (item 2)', () => {
  it('names Tachyon holder, ports, tables and autostart warning', () => {
    const view = buildConflictView(
      {
        clear: false,
        tachyon_present: true,
        tachyon_autostart: true,
        tables: ['TachyonTable'],
        ports: [
          {
            protocol: 'tcp',
            endpoint: '0.0.0.0:1602',
            socket: '0.0.0.0:1602',
            program: 'tachyon-core',
            pid: 24085,
            holder: 'tachyon-core (pid 24085) on 0.0.0.0:1602',
          },
          {
            protocol: 'tcp',
            endpoint: '127.0.0.1:1603',
            socket: '0.0.0.0:1603',
            program: 'tachyon-core',
            pid: 24085,
            holder: 'tachyon-core (pid 24085) on 0.0.0.0:1603',
          },
        ],
      },
      null,
      1000,
    );
    expect(view.visible).toBe(true);
    expect(view.canSwitch).toBe(true);
    expect(view.title).toContain('Tachyon');
    expect(view.lines.join(' ')).toContain('tachyon-core (pid 24085)');
    expect(view.lines.join(' ')).toContain('1603');
    expect(view.lines.join(' ')).toContain('autostart');
  });

  it('computes left seconds from expires_at and switches to active countdown card', () => {
    const view = buildConflictView(
      null,
      {
        active: true,
        confirmed: false,
        left_s: 999,
        started_at: 990,
        expires_at: 1050,
        result: 'pending',
      },
      1010,
    );
    expect(view.switchActive).toBe(true);
    expect(view.leftSec).toBe(40);
    expect(view.title).toContain('40');
  });
});
