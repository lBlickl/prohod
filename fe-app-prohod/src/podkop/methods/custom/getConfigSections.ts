import { Prohod } from '../../types';

// The settings and the rules of the file: the sources and the rows of the rules are what the
// rules take their servers from, not sections themselves (getConfigModel reads them).
export async function getConfigSections(): Promise<Prohod.ConfigSection[]> {
  return uci
    .load('svoboda')
    .then(() =>
      (uci.sections('svoboda') as unknown as Prohod.ConfigSection[]).filter(
        (section) =>
          section['.type'] === 'settings' || section['.type'] === 'section',
      ),
    );
}
