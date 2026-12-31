import type { Prohod } from '../../types';

type Call = () => Promise<Prohod.BitTorrentReport | number>;

let backendBitTorrent: Call | undefined;
let backendBitTorrentReset: Call | undefined;

// answerOf is the report a method answered; undefined when podkop does not run or is of a version
// before the method
async function answerOf(
  call: Call,
): Promise<Prohod.BitTorrentReport | undefined> {
  try {
    const reply = await call();
    return typeof reply === 'object' && reply !== null ? reply : undefined;
  } catch {
    return undefined;
  }
}

// getBitTorrent is what the BitTorrent traffic of the LAN came to
export function getBitTorrent() {
  backendBitTorrent ??= rpc.declare<Prohod.BitTorrentReport | number>({
    object: 'prohod',
    method: 'bittorrent',
    nobatch: true,
  });
  return answerOf(backendBitTorrent);
}

// resetBitTorrent starts the statistics again and answers them
export function resetBitTorrent() {
  backendBitTorrentReset ??= rpc.declare<Prohod.BitTorrentReport | number>({
    object: 'prohod',
    method: 'bittorrent_reset',
    nobatch: true,
  });
  return answerOf(backendBitTorrentReset);
}
