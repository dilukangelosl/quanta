// Off chain half of src/XMSS.sol. Any change here must keep test/vectors green.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

export const LEN1 = 64;
export const LEN2 = 3;
export const LEN = LEN1 + LEN2;
const MAX_STEP = 15;
const MAX_HEIGHT = 20;

const DOMAIN_CHAIN = 0;
const DOMAIN_LEAF = 1;
const DOMAIN_NODE = 2;
const DOMAIN_MSG = 3;
const DOMAIN_SK = 4;

const u8 = (n: number) => Uint8Array.of(n & 0xff);
const u32 = (n: number) => Uint8Array.of(n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff);
const H = (...parts: Uint8Array[]) => keccak_256(concatBytes(...parts));

export interface PublicKey {
  root: Uint8Array;
  pkSeed: Uint8Array;
  height: number;
}

export interface KeyTree extends PublicKey {
  /** levels[0] are leaves, levels[height] is [root]. Public data, safe to cache. */
  levels: Uint8Array[][];
  /** Secret. Never log, persist unencrypted or send anywhere. */
  skSeed: Uint8Array;
}

function chain(pkSeed: Uint8Array, leaf: number, index: number, x: Uint8Array, start: number, end: number) {
  for (let s = start; s < end; s++) x = H(pkSeed, u8(DOMAIN_CHAIN), u32(leaf), u8(index), u8(s), x);
  return x;
}

function digits(pkSeed: Uint8Array, leaf: number, message: Uint8Array): number[] {
  const d = H(pkSeed, u8(DOMAIN_MSG), u32(leaf), message);
  const out: number[] = [];
  for (const b of d) out.push(b >> 4, b & 0xf);
  const checksum = out.reduce((acc, x) => acc + MAX_STEP - x, 0);
  out.push((checksum >> 8) & 0xf, (checksum >> 4) & 0xf, checksum & 0xf);
  return out;
}

const secret = (skSeed: Uint8Array, leaf: number, index: number) => H(skSeed, u8(DOMAIN_SK), u32(leaf), u8(index));

function leafPublic(skSeed: Uint8Array, pkSeed: Uint8Array, leaf: number) {
  const pk: Uint8Array[] = [];
  for (let i = 0; i < LEN; i++) pk.push(chain(pkSeed, leaf, i, secret(skSeed, leaf, i), 0, MAX_STEP));
  return H(pkSeed, u8(DOMAIN_LEAF), u32(leaf), ...pk);
}

const node = (pkSeed: Uint8Array, level: number, index: number, l: Uint8Array, r: Uint8Array) =>
  H(pkSeed, u8(DOMAIN_NODE), u8(level), u32(index), l, r);

function seeds(master: Uint8Array, epoch: number, height: number) {
  if (master.length !== 32) throw new Error('master secret must be 32 bytes');
  if (!Number.isInteger(height) || height < 1 || height > MAX_HEIGHT) throw new Error('height out of range');
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) throw new Error('epoch out of range');
  return {
    skSeed: H(utf8ToBytes('quanta.v1.sk'), u32(epoch), master),
    pkSeed: H(utf8ToBytes('quanta.v1.pk'), u32(epoch), master),
  };
}

/** Public seed of key tree `epoch`. One hash, so wallets can find the active epoch cheaply. */
export function publicSeed(master: Uint8Array, epoch: number): Uint8Array {
  return seeds(master, epoch, 1).pkSeed;
}

function buildTree(skSeed: Uint8Array, pkSeed: Uint8Array, height: number, leaves: Uint8Array[]): KeyTree {
  const levels: Uint8Array[][] = [leaves];
  for (let l = 1; l <= height; l++) {
    const prev = levels[l - 1];
    const cur: Uint8Array[] = [];
    for (let i = 0; i < prev.length / 2; i++) cur.push(node(pkSeed, l, i, prev[2 * i], prev[2 * i + 1]));
    levels.push(cur);
  }
  return { root: levels[height][0], pkSeed, height, levels, skSeed };
}

/**
 * Derive key tree number `epoch` from a 32 byte master secret.
 * Use a new epoch for every rotation: the account refuses roots it has seen before.
 * Cost is 2**height * 67 * 15 hashes: about 5s at height 10 in JS. For larger
 * trees use the native quanta-keygen binary and {@link loadKeyTree}.
 */
export function deriveKeyTree(master: Uint8Array, epoch: number, height: number): KeyTree {
  const { skSeed, pkSeed } = seeds(master, epoch, height);
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < 1 << height; i++) leaves.push(leafPublic(skSeed, pkSeed, i));
  return buildTree(skSeed, pkSeed, height, leaves);
}

/**
 * Build a key tree from leaves computed by native/quanta-keygen.
 * The leaf file is not trusted blindly: the first, last and `spotChecks`
 * random leaves are recomputed here and must match, which catches a wrong
 * master, epoch or height and any divergence in the native implementation.
 */
export function loadKeyTree(
  master: Uint8Array,
  epoch: number,
  height: number,
  leafBytes: Uint8Array,
  spotChecks = 16,
): KeyTree {
  const { skSeed, pkSeed } = seeds(master, epoch, height);
  const count = 1 << height;
  if (leafBytes.length !== count * 32) throw new Error(`expected ${count * 32} bytes of leaves`);
  const leaves: Uint8Array[] = [];
  for (let i = 0; i < count; i++) leaves.push(leafBytes.slice(i * 32, i * 32 + 32));

  const picks = new Uint32Array(spotChecks);
  crypto.getRandomValues(picks);
  for (const i of [0, count - 1, ...Array.from(picks, (x) => x % count)]) {
    if (!equal(leafPublic(skSeed, pkSeed, i), leaves[i])) throw new Error(`leaf ${i} does not match this master secret`);
  }
  return buildTree(skSeed, pkSeed, height, leaves);
}

export interface RawSignature {
  leaf: number;
  ots: Uint8Array[];
  path: Uint8Array[];
}

/**
 * Low level one time signature. Signing twice with the same leaf leaks enough
 * of the secret chains to forge. Prefer {@link Signer}, which enforces state.
 */
export function signWithLeaf(tree: KeyTree, leaf: number, message: Uint8Array): RawSignature {
  if (message.length !== 32) throw new Error('message must be a 32 byte hash');
  if (!Number.isInteger(leaf) || leaf < 0 || leaf >= 1 << tree.height) throw new Error('leaf out of range');
  const ots = digits(tree.pkSeed, leaf, message).map((d, i) =>
    chain(tree.pkSeed, leaf, i, secret(tree.skSeed, leaf, i), 0, d),
  );
  const path: Uint8Array[] = [];
  for (let l = 0, idx = leaf; l < tree.height; l++, idx >>= 1) path.push(tree.levels[l][idx ^ 1]);
  return { leaf, ots, path };
}

/** Recompute the root implied by a signature. Mirrors XMSS.computeRoot. */
export function computeRoot(pk: Omit<PublicKey, 'root'>, sig: RawSignature, message: Uint8Array): Uint8Array {
  const pubs = digits(pk.pkSeed, sig.leaf, message).map((d, i) =>
    chain(pk.pkSeed, sig.leaf, i, sig.ots[i], d, MAX_STEP),
  );
  let cur = H(pk.pkSeed, u8(DOMAIN_LEAF), u32(sig.leaf), ...pubs);
  for (let l = 0, idx = sig.leaf; l < sig.path.length; l++, idx >>= 1) {
    cur = idx & 1 ? node(pk.pkSeed, l + 1, idx >> 1, sig.path[l], cur) : node(pk.pkSeed, l + 1, idx >> 1, cur, sig.path[l]);
  }
  return cur;
}

export function verify(pk: PublicKey, sig: RawSignature, message: Uint8Array): boolean {
  if (message.length !== 32 || sig.ots.length !== LEN || sig.path.length !== pk.height) return false;
  if (sig.leaf < 0 || sig.leaf >= 1 << pk.height) return false;
  return equal(computeRoot(pk, sig, message), pk.root);
}

/** abi.encode(uint32 leaf, bytes32[] ots, bytes32[] path), the layout QuantaAccount decodes. */
export function encodeSignature(sig: RawSignature): Uint8Array {
  const word = (n: number) => {
    const w = new Uint8Array(32);
    new DataView(w.buffer).setUint32(28, n);
    return w;
  };
  const otsOffset = 3 * 32;
  const pathOffset = otsOffset + 32 * (1 + sig.ots.length);
  return concatBytes(
    word(sig.leaf), word(otsOffset), word(pathOffset),
    word(sig.ots.length), ...sig.ots,
    word(sig.path.length), ...sig.path,
  );
}

function equal(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Stateful signer. The next leaf is persisted BEFORE a signature is returned,
 * so a crash can only ever burn a leaf, never reuse one.
 */
export class Signer {
  #tree: KeyTree;
  #next: number;
  #persist: (nextLeaf: number) => Promise<void>;

  /**
   * @param nextLeaf the first unused leaf. After restoring from backup, read
   *   nextLeaf from the account and add a safety margin, since signed operations
   *   that never landed on chain still consumed leaves. Rotating is safer still.
   * @param persist durable write of the counter; must not resolve until it is on disk.
   */
  constructor(tree: KeyTree, nextLeaf: number, persist: (nextLeaf: number) => Promise<void>) {
    this.#tree = tree;
    this.#next = nextLeaf;
    this.#persist = persist;
  }

  get remaining() {
    return (1 << this.#tree.height) - this.#next;
  }

  async sign(message: Uint8Array): Promise<Uint8Array> {
    const leaf = this.#next;
    if (leaf >= 1 << this.#tree.height) throw new Error('key tree exhausted, rotate the key');
    this.#next = leaf + 1;
    await this.#persist(this.#next);
    return encodeSignature(signWithLeaf(this.#tree, leaf, message));
  }
}
