import { COMMAND_TIMEOUT } from '../constants';
import { withTimeout } from './withTimeout';

interface ExecuteShellCommandParams {
  command: string;
  args: string[];
  timeout?: number;
}

interface ExecuteShellCommandResponse {
  stdout: string;
  stderr: string;
  code?: number;
}

type ExecuteFile = (
  command: string,
  args: string[],
) => Promise<ExecuteShellCommandResponse | number>;

// WRITE_COMMANDS lists every command of class Write in backend ctl.Methods (including
// aliases stop and restart of start). Read commands use ubus prohod.run, which the read ACL
// grants; write commands use ubus prohod.run_write (or /usr/bin/svoboda via file.exec when the
// backend does not answer them in process), which only the write ACL grants. Tested against
// ctl/methods.go by TestFrontendWriteCommandsAndACLContract.
export const WRITE_COMMANDS: readonly string[] = [
  'bittorrent_record',
  'bittorrent_reset',
  'check_dataplane',
  'clash_api',
  'list_update',
  'outbound_check_start',
  'reload',
  'restore_routing',
  'service_switch',
  'restart',
  'start',
  'stop',
  'subscription_load',
  'subscription_load_cancel',
  'subscription_load_start',
  'subscription_update',
  'subscription_update_start',
  'yacd_builtin',
];

const WRITE_COMMAND_SET = new Set<string>(WRITE_COMMANDS);
const PROHOD = '/usr/bin/svoboda';

let executeFile: ExecuteFile | undefined;
let backendRun: ExecuteFile | undefined;
let backendRunWrite: ExecuteFile | undefined;

// The commands of /usr/bin/svoboda are asked first of the running backend: ubus prohod.run
// answers read commands without a program started for a call, and ubus prohod.run_write
// answers write commands of class Write, both in the form of file.exec. A command the
// running backend does not answer itself (StatusNotSupported), or no running backend at
// all, falls back to the program through rpcd file.exec (granted only by the write ACL).
// A call that got no answer (LuCI gave up waiting) is not run again by the program: the
// backend may still be running it.
async function askBackend(
  args: string[],
  write: boolean,
): Promise<ExecuteShellCommandResponse | undefined> {
  if (write) {
    backendRunWrite ??= rpc.declare<ExecuteShellCommandResponse | number>({
      object: 'prohod',
      method: 'run_write',
      params: ['command', 'params'],
      nobatch: true,
    });
  } else {
    backendRun ??= rpc.declare<ExecuteShellCommandResponse | number>({
      object: 'prohod',
      method: 'run',
      params: ['command', 'params'],
      nobatch: true,
    });
  }
  const call = write ? backendRunWrite : backendRun;
  try {
    const reply = await call!(args[0], args.slice(1));
    return typeof reply === 'object' && reply !== null ? reply : undefined;
  } catch (err) {
    // the errors of rpc.js for an answer that came: "RPC call to prohod/run failed with ..."
    if (/^RPC call to /.test((err as Error)?.message ?? '')) return undefined;
    throw err;
  }
}

// fs.exec leaves the call to LuCI, which gathers the calls of one frame into a single
// request; the router answers such a request call by call, so a quick command waits for
// the slow ones asked beside it. Here every command is a request of its own.
async function execute(
  command: string,
  args: string[],
): Promise<ExecuteShellCommandResponse> {
  if (command === PROHOD && args.length) {
    const answered = await askBackend(args, WRITE_COMMAND_SET.has(args[0]));
    if (answered) return answered;
  }

  executeFile ??= rpc.declare<ExecuteShellCommandResponse | number>({
    object: 'file',
    method: 'exec',
    params: ['command', 'params', 'env'],
    nobatch: true,
  });

  const reply = await executeFile(command, args);

  // a number is the error code of the call itself, as fs.exec reports it by throwing
  if (typeof reply !== 'object' || reply === null) {
    throw new Error(`${command}: rpc error ${reply}`);
  }

  return reply;
}

export async function executeShellCommand({
  command,
  args,
  timeout = COMMAND_TIMEOUT,
}: ExecuteShellCommandParams): Promise<ExecuteShellCommandResponse> {
  try {
    return await withTimeout(
      execute(command, args),
      timeout,
      [command, ...args].join(' '),
    );
  } catch (err) {
    const error = err as Error;
    return { stdout: '', stderr: error?.message, code: 0 };
  }
}
