import { executeShellCommand } from '../../../helpers';
import { Prohod } from '../../types';

export async function callBaseMethod<T>(
  method: Prohod.AvailableMethods,
  args: string[] = [],
  command: string = '/usr/bin/svoboda',
  timeout: number = 15000,
): Promise<Prohod.MethodResponse<T>> {
  const response = await executeShellCommand({
    command,
    args: [method as string, ...args],
    timeout,
  });

  if (response.stdout) {
    try {
      return {
        success: true,
        data: JSON.parse(response.stdout) as T,
      };
    } catch (_e) {
      return {
        success: true,
        data: response.stdout as T,
      };
    }
  }

  // why there is no answer: what the command printed on its error output, the call cut by its
  // timeout (executeShellCommand), or its exit status
  return {
    success: false,
    error:
      response.stderr?.trim() ||
      (response.code ? `exit status ${response.code}` : ''),
  };
}
