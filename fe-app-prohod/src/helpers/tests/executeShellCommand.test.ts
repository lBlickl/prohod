import { beforeEach, describe, expect, it, vi } from 'vitest';
import { executeShellCommand, WRITE_COMMANDS } from '../executeShellCommand';

// withTimeout logs through the whole page (its module imports every tab)
vi.mock('../withTimeout', () => ({
  withTimeout: <T>(promise: Promise<T>) => promise,
}));

// rpc.declare of LuCI, standing in: what ubus prohod run / prohod run_write and file.exec
// answer, and the calls each got. Separate handlers per method prove which method the
// helper calls for a command.
let runHandler: (command: string, params: string[]) => Promise<unknown>;
let runWriteHandler: (command: string, params: string[]) => Promise<unknown>;
const calls: string[] = [];

(globalThis as unknown as { rpc: unknown }).rpc = {
  declare:
    ({ object, method }: { object: string; method: string }) =>
    async (...args: unknown[]) => {
      const cmd = String(args[0]);
      const params = (args[1] as string[]) ?? [];
      calls.push(`${object}.${method} ${JSON.stringify(args)}`);
      if (object === 'prohod' && method === 'run')
        return runHandler(cmd, params);
      if (object === 'prohod' && method === 'run_write')
        return runWriteHandler(cmd, params);
      return { code: 0, stdout: 'from the program\n', stderr: '' };
    },
};

describe('executeShellCommand', () => {
  beforeEach(() => {
    calls.length = 0;
    runHandler = async () => ({
      code: 0,
      stdout: 'from the backend\n',
      stderr: '',
    });
    runWriteHandler = async () => ({
      code: 0,
      stdout: 'from the backend write\n',
      stderr: '',
    });
  });

  it('takes the answer of the running backend for a read command via run', async () => {
    const reply = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: ['check_nft_rules', 'label'],
    });
    expect(reply.stdout).toBe('from the backend\n');
    expect(calls).toEqual(['prohod.run ["check_nft_rules",["label"]]']);
  });

  it.each(['clash_api', 'subscription_load', 'outbound_check_start'])(
    'asks run_write, never run, for write command %s',
    async (command) => {
      const reply = await executeShellCommand({
        command: '/usr/bin/svoboda',
        args: [command, 'arg'],
      });
      expect(reply.stdout).toBe('from the backend write\n');
      expect(calls).toEqual([`prohod.run_write ["${command}",["arg"]]`]);
    },
  );

  it('lists only write-class commands in WRITE_COMMANDS', () => {
    expect(WRITE_COMMANDS).toContain('clash_api');
    expect(WRITE_COMMANDS).toContain('subscription_load');
    expect(WRITE_COMMANDS).toContain('stop');
    expect(WRITE_COMMANDS).not.toContain('get_status');
    expect(WRITE_COMMANDS).not.toContain('check_dns_available');
  });

  it('falls back to the write ACL program when run_write does not support it', async () => {
    runWriteHandler = async () => 8;
    const reply = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: ['subscription_load', 'https://example.test/list'],
    });
    expect(reply.stdout).toBe('from the program\n');
    expect(calls).toEqual([
      'prohod.run_write ["subscription_load",["https://example.test/list"]]',
      'file.exec ["/usr/bin/svoboda",["subscription_load","https://example.test/list"]]',
    ]);
  });

  it('runs the program when the backend does not run', async () => {
    runHandler = async () => {
      throw new Error(
        'RPC call to prohod/run failed with error -32000: Object not found',
      );
    };
    const reply = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: ['get_status'],
    });
    expect(reply.stdout).toBe('from the program\n');
    expect(calls).toEqual([
      'prohod.run ["get_status",[]]',
      'file.exec ["/usr/bin/svoboda",["get_status"]]',
    ]);
  });

  it('runs the program for a read command the backend does not answer in process', async () => {
    runHandler = async () => 8;
    const reply = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: ['global_check'],
    });
    expect(reply.stdout).toBe('from the program\n');
    expect(calls).toEqual([
      'prohod.run ["global_check",[]]',
      'file.exec ["/usr/bin/svoboda",["global_check"]]',
    ]);
  });

  it('does not run the program again for a call that got no answer', async () => {
    runWriteHandler = async () => {
      throw new Error('XHR request timed out');
    };
    const reply = await executeShellCommand({
      command: '/usr/bin/svoboda',
      args: ['clash_api', 'upgrade_ui'],
    });
    expect(reply.stdout).toBe('');
    expect(reply.stderr).toBe('XHR request timed out');
    expect(calls).toEqual(['prohod.run_write ["clash_api",["upgrade_ui"]]']);
  });

  it('runs other programs (init script) directly via file.exec without ubus run', async () => {
    await executeShellCommand({
      command: '/etc/init.d/svoboda',
      args: ['restart'],
    });
    expect(calls).toEqual(['file.exec ["/etc/init.d/svoboda",["restart"]]']);
  });
});
