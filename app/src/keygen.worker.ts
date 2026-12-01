// Key trees take a while in JS, so leaves are derived off the main thread,
// split across one worker per core. Only public leaves come back.
import { deriveLeaves, type KeyId } from '@quanta/sdk';

self.onmessage = (e: MessageEvent<{ master: Uint8Array; id: KeyId; from: number; to: number }>) => {
  const { master, id, from, to } = e.data;
  const leaves = deriveLeaves(master, id, from, to);
  master.fill(0);
  (self as unknown as Worker).postMessage(leaves, [leaves.buffer]);
};
