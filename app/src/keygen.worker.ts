// Key trees take a few seconds in JS, so they are derived off the main thread.
import { deriveKeyTree } from '@quanta/sdk';

self.onmessage = (e: MessageEvent<{ master: Uint8Array; epoch: number; height: number }>) => {
  const { master, epoch, height } = e.data;
  const tree = deriveKeyTree(master, epoch, height);
  const leaves = new Uint8Array(tree.levels[0].length * 32);
  tree.levels[0].forEach((l, i) => leaves.set(l, i * 32));
  master.fill(0);
  (self as unknown as Worker).postMessage(leaves, [leaves.buffer]);
};
