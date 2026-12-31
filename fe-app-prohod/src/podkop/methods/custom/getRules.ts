import { ProhodShellMethods } from '../shell';
import { Prohod } from '../../types';

let backendRules: (() => Promise<Prohod.RulesReport | number>) | undefined;

const isReport = (reply: unknown): reply is Prohod.RulesReport =>
  typeof reply === 'object' &&
  reply !== null &&
  typeof (reply as Prohod.RulesReport).status === 'object';

// getRules asks the backend for the state of the rules (the method rules of its object on ubus).
// Without such an object (no backend runs) or without a grant of the session for it (a login of
// before an upgrade) the command of the program answers, which says that podkop is stopped.
// undefined when neither did: the router did not answer.
export async function getRules(): Promise<Prohod.RulesReport | undefined> {
  backendRules ??= rpc.declare<Prohod.RulesReport | number>({
    object: 'prohod',
    method: 'rules',
    nobatch: true,
  });
  try {
    const reply = await backendRules();
    if (isReport(reply)) return reply;
  } catch (err) {
    // the errors of rpc.js for an answer that came: "RPC call to podkop/rules failed with ...";
    // another one is no answer at all, and asking again would only wait as long
    if (!/^RPC call to /.test((err as Error)?.message ?? '')) return undefined;
  }
  const reply = await ProhodShellMethods.rules();
  return reply.success && isReport(reply.data) ? reply.data : undefined;
}
