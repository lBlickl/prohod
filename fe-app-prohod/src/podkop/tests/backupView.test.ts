import { describe, expect, it, vi } from 'vitest';
import { loadView } from './viewHarness';

type AnyFn = (...args: unknown[]) => unknown;

function loadBackup(rpc?: Record<string, unknown>) {
  const rpcMock = rpc || {
    declare: vi.fn(
      () => () => Promise.resolve({ code: 0, stdout: '', stderr: '' }),
    ),
  };
  const view = loadView('backup.js', {}, {}, { rpc: rpcMock });
  return view.exports as unknown as {
    createBackupContent: AnyFn;
    normalizeExecReply: AnyFn;
    parseImportReply: AnyFn;
    descriptorKey: AnyFn;
    makeBackupController: AnyFn;
    formatImportSummary: AnyFn;
    exportFileName: AnyFn;
  };
}

describe('backup.js helpers', () => {
  it('parses JSON reply even when process exit code is nonzero after rollback', () => {
    const api = loadBackup();
    const raw = {
      code: 1,
      stdout: JSON.stringify({
        ok: false,
        rolled_back: true,
        restore_applied: true,
        message: 'rolled back',
      }),
      stderr: 'Error: rolled back',
    };
    const parsed = api.parseImportReply(raw) as Record<string, unknown>;
    expect(parsed.rolled_back).toBe(true);
    expect(parsed.restore_applied).toBe(true);
    expect(() =>
      api.parseImportReply({ code: 1, stdout: '', stderr: 'boom' }),
    ).toThrow(/boom/);
    expect(() => api.parseImportReply({ code: 1, stdout: 'not json' })).toThrow(
      /not valid JSON/,
    );
  });

  it('formats summary lines with counts, rollback and notes', () => {
    const api = loadBackup();
    const text = api.formatImportSummary({
      ok: false,
      applied: false,
      rolled_back: true,
      restore_applied: true,
      format: 'forkop',
      rules: 3,
      previous_rules: 1,
      sources: 2,
      previous_sources: 1,
      members: 4,
      message: 'failed apply',
      backup_file: '/etc/prohod/backups/a.uci',
      notes: ['skipped list X'],
    }) as string;
    expect(text).toContain('Rules: 3 (was 1)');
    expect(text).toContain('Backup of previous settings');
    expect(text).toContain('skipped list X');
    expect(text).toContain('Previous settings were restored automatically');
    expect(api.exportFileName(new Date('2027-01-01T12:34:56Z'))).toBe(
      'prohod-backup-2027-01-01T12-34-56.uci',
    );
  });
});

describe('makeBackupController', () => {
  const TMP = '/tmp/svoboda-import.uci';
  function fakeFileIo() {
    return { write: vi.fn(async () => {}), remove: vi.fn(async () => {}) };
  }

  it('writes pasted text to a 0600 temp file, passes --from-file and cleans it up', async () => {
    const calls: Array<{ cmd: string; args: string[] }> = [];
    const exec = vi.fn(async (cmd: string, args: string[]) => {
      calls.push({ cmd, args });
      if (args.includes('--apply')) {
        return {
          code: 1,
          stdout: JSON.stringify({
            ok: false,
            applied: false,
            rolled_back: true,
            message: 'refused',
          }),
          stderr: 'Error: refused',
        };
      }
      return {
        code: 0,
        stdout: JSON.stringify({
          ok: true,
          applied: false,
          format: 'forkop',
          rules: 1,
          sources: 1,
          message: 'preview ok',
        }),
        stderr: '',
      };
    });
    const io = fakeFileIo();
    const api = loadBackup();
    const controller = api.makeBackupController(exec, io) as {
      preview: (d: Record<string, unknown>) => Promise<Record<string, unknown>>;
      canApply: (d: Record<string, unknown>) => boolean;
      apply: (d: Record<string, unknown>) => Promise<Record<string, unknown>>;
    };
    const desc = { kind: 'text', source: 'auto', content: 'config settings' };
    await controller.preview(desc);
    expect(calls).toHaveLength(1);
    expect(calls[0].args).toEqual([
      'import_config',
      '--source',
      'auto',
      '--from-file',
      TMP,
    ]);
    expect(calls[0].args).not.toContain('--apply');
    expect(io.write).toHaveBeenCalledWith(TMP, 'config settings', 384);
    expect(io.remove).toHaveBeenCalledWith(TMP);
    expect(calls[0].args).not.toContain('config settings');
    expect(controller.canApply(desc)).toBe(true);
    expect(
      controller.canApply({ ...desc, content: 'config settings\noption a b' }),
    ).toBe(false);

    const blocked = await controller.apply({
      ...desc,
      content: 'edited without preview',
    });
    expect(blocked.ok).toBe(false);
    expect(calls).toHaveLength(1);

    const failedApply = await controller.apply(desc);
    expect(failedApply.ok).toBe(false);
    expect(failedApply.rolled_back).toBe(true);
    expect(calls).toHaveLength(2);
    expect(calls[1].args).toContain('--apply');
    expect(io.remove).toHaveBeenCalledTimes(2);
    expect(controller.canApply(desc)).toBe(false);
  });

  it('cleans the temp file even when exec throws', async () => {
    const exec = vi.fn(async () => {
      throw new Error('rpc error');
    });
    const io = fakeFileIo();
    const api = loadBackup();
    const controller = api.makeBackupController(exec, io) as {
      preview: (d: Record<string, unknown>) => Promise<Record<string, unknown>>;
    };
    await expect(
      controller.preview({ kind: 'text', source: 'auto', content: 'abc' }),
    ).rejects.toThrow('rpc error');
    expect(io.remove).toHaveBeenCalledWith(TMP);
  });

  it('supports router-file migration descriptors and export error handling', async () => {
    const calls: Array<{ args: string[] }> = [];
    const exec = vi.fn(async (_cmd: string, args: string[]) => {
      calls.push({ args });
      if (args[0] === 'export_config')
        return { code: 1, stdout: '', stderr: 'no permission' };
      return {
        code: 0,
        stdout: JSON.stringify({ ok: true, applied: false, rules: 2 }),
        stderr: '',
      };
    });
    const io = fakeFileIo();
    const api = loadBackup();
    const controller = api.makeBackupController(exec, io) as {
      preview: (d: Record<string, unknown>) => Promise<Record<string, unknown>>;
      canApply: (d: Record<string, unknown>) => boolean;
      exportNow: () => Promise<string>;
    };
    const desc = { kind: 'file', path: '/etc/config/podkop', source: 'podkop' };
    await controller.preview(desc);
    expect(calls[0].args).toEqual([
      'import_config',
      '--source',
      'podkop',
      '--from-file',
      '/etc/config/podkop',
    ]);
    expect(io.write).not.toHaveBeenCalled();
    expect(io.remove).not.toHaveBeenCalled();
    expect(controller.canApply(desc)).toBe(true);
    await expect(controller.exportNow()).rejects.toThrow(/no permission/);
    expect(calls[1].args).toEqual(['export_config']);
  });
});

describe('backup.js LuCI module', () => {
  it('mounts a DummyValue and builds its DOM panel without running RPC calls', () => {
    const rpcExec = vi.fn(() =>
      Promise.resolve({ code: 0, stdout: '', stderr: '' }),
    );
    const declare = vi.fn(() => rpcExec);
    const api = loadBackup({ declare });
    let mounted: Record<string, unknown> = {};
    const returned = api.createBackupContent({
      option: (_cls: unknown, name: string) => {
        mounted = { option: name };
        return mounted;
      },
    }) as Record<string, unknown>;
    expect(returned).toBeTruthy();
    expect(mounted.rawhtml).toBe(true);
    const node = (mounted.cfgvalue as () => { tag: string })();
    expect(node.tag).toBe('div');
    expect(rpcExec).not.toHaveBeenCalled();
  });
});
