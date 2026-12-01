import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveKeyTree, loadKeyTree, publicSeed, signWithLeaf, verify, Signer, LEN, type KeyId } from '../src/xmss.ts';

const master = new Uint8Array(32).fill(7);
const id: KeyId = { chainId: 33139, factory: '0x1b7Ab790793192c4DFaB318D46d0FE293F51d772', epoch: 0, height: 3 };
const tree = deriveKeyTree(master, id);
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

test('epoch, height, chain and factory each give unrelated one time keys', () => {
  const sig = (t: ReturnType<typeof deriveKeyTree>) => signWithLeaf(t, 0, msg).ots[0];
  for (const other of [{ ...id, epoch: 1 }, { ...id, height: 4 }, { ...id, chainId: 1 }, { ...id, factory: '0x0000000000000000000000000000000000000001' }]) {
    const t = deriveKeyTree(master, other);
    assert.notDeepEqual(t.pkSeed, tree.pkSeed);
    assert.notDeepEqual(t.levels[0][0], tree.levels[0][0]);
    assert.notDeepEqual(sig(t), sig(tree));
  }
});

test('a signature only verifies against the tree it was made for', () => {
  const s = signWithLeaf(tree, 0, msg);
  assert.ok(!verify({ ...tree, root: new Uint8Array(32).fill(3) }, s, msg));
});

test('signer persists before releasing a signature and never reuses a leaf', async () => {
  const saved: number[] = [];
  const signer = new Signer(tree, 6, async (n) => void saved.push(n));
  await signer.sign(msg, 1);
  await signer.sign(msg, 1);
  assert.deepEqual(saved, [7, 8]);
  await assert.rejects(signer.sign(msg, 1), /exhausted/);
});

test('a failed persist withholds the signature and still burns the leaf', async () => {
  let fail = true;
  const signer = new Signer(tree, 0, async () => { if (fail) throw new Error('disk'); });
  await assert.rejects(signer.sign(msg, 1), /disk/);
  fail = false;
  assert.equal(signer.remaining, 7);
});

test('loadKeyTree accepts matching leaves and rejects tampered ones', () => {
  const bytes = new Uint8Array(tree.levels[0].flatMap((l) => [...l]));
  assert.deepEqual(loadKeyTree(master, id, bytes).root, tree.root);
  assert.throws(() => loadKeyTree(master, { ...id, epoch: 1 }, bytes), /does not match/);
  const bad = bytes.slice();
  bad[7 * 32] ^= 1; // last leaf is always checked
  assert.throws(() => loadKeyTree(master, id, bad), /does not match/);
});

test('publicSeed matches the derived tree', () => {
  assert.deepEqual(publicSeed(master, id), tree.pkSeed);
});

test('concurrent signs persist strictly in order', async () => {
  const saved: number[] = [];
  const signer = new Signer(tree, 0, async (n) => {
    await new Promise((r) => setTimeout(r, n === 1 ? 20 : 0)); // first write is slow
    saved.push(n);
  });
  await Promise.all([signer.sign(msg, 1), signer.sign(msg, 1), signer.sign(msg, 1)]);
  assert.deepEqual(saved, [1, 2, 3]);
});

test('loadKeyTree can recompute every leaf', () => {
  const bytes = new Uint8Array(tree.levels[0].flatMap((l) => [...l]));
  bytes[3 * 32] ^= 1; // a middle leaf that a spot check would usually miss
  assert.throws(() => loadKeyTree(master, id, bytes, Infinity), /does not match/);
});
