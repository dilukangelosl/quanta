import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveKeyTree, loadKeyTree, publicSeed, signWithLeaf, verify, Signer, LEN } from '../src/xmss.ts';

const master = new Uint8Array(32).fill(7);
const tree = deriveKeyTree(master, 0, 3);
const msg = new Uint8Array(32).fill(1);

test('signatures verify against the root for every leaf', () => {
  for (let leaf = 0; leaf < 8; leaf++) assert.ok(verify(tree, signWithLeaf(tree, leaf, msg), msg));
});

test('tampering with message, ots, path or leaf breaks verification', () => {
  const sig = signWithLeaf(tree, 5, msg);
  assert.ok(!verify(tree, sig, new Uint8Array(32).fill(2)));
  assert.ok(!verify(tree, { ...sig, leaf: 4 }, msg));
  const ots = sig.ots.map((x) => x.slice());
  ots[LEN - 1][0] ^= 1;
  assert.ok(!verify(tree, { ...sig, ots }, msg));
  const path = sig.path.map((x) => x.slice());
  path[2][31] ^= 1;
  assert.ok(!verify(tree, { ...sig, path }, msg));
});

test('epochs produce unrelated trees', () => {
  assert.notDeepEqual(deriveKeyTree(master, 1, 3).root, tree.root);
});

test('signer persists before releasing a signature and never reuses a leaf', async () => {
  const saved: number[] = [];
  const signer = new Signer(tree, 6, async (n) => void saved.push(n));
  await signer.sign(msg);
  await signer.sign(msg);
  assert.deepEqual(saved, [7, 8]);
  await assert.rejects(signer.sign(msg), /exhausted/);
});

test('a failed persist withholds the signature and still burns the leaf', async () => {
  let fail = true;
  const signer = new Signer(tree, 0, async () => { if (fail) throw new Error('disk'); });
  await assert.rejects(signer.sign(msg), /disk/);
  fail = false;
  assert.equal(signer.remaining, 7);
});

test('loadKeyTree accepts matching leaves and rejects tampered ones', () => {
  const bytes = new Uint8Array(tree.levels[0].flatMap((l) => [...l]));
  assert.deepEqual(loadKeyTree(master, 0, 3, bytes).root, tree.root);
  assert.throws(() => loadKeyTree(master, 1, 3, bytes), /does not match/);
  const bad = bytes.slice();
  bad[7 * 32] ^= 1; // last leaf is always checked
  assert.throws(() => loadKeyTree(master, 0, 3, bad), /does not match/);
});

test('publicSeed matches the derived tree', () => {
  assert.deepEqual(publicSeed(master, 0), tree.pkSeed);
});
