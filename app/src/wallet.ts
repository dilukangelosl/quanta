// Wallet core: storage, vaults, key trees, devices and the ERC 4337 account.
//
// Model (see SECURITY.md):
//  * The account has one key tree per signer slot, each with its own on chain
//    leaf counter. Slot 0 is the recovery key, derived from the 24 word
//    phrase. Every device has its own random secret and its own slot.
//  * The phrase is only held (encrypted) until the setup operation that
//    registers this device has landed. After that it is wiped, and the phrase
//    on paper is the only copy.
//  * Leaf counters live in IndexedDB keyed by account and public seed. Every
//    write is max(stored, new), under one Web Lock, committed with strict
//    durability before the signature exists. A device that loses its storage
//    loses its secret too, so storage loss can never lead to key reuse.
//  * Vaults are bound to the account address, the slot and the recovery key.
//    Addresses, operation hashes and receipts are computed or checked locally.
//    Relayer gas suggestions are capped before anything is signed.
import {
  bytesToHex,
  createPublicClient,
  encodeFunctionData,
  hexToBytes,
  http,
  type Address,
  type Hex,
} from 'viem';
import { apeChain } from 'viem/chains';
import {
  createBundlerClient,
  entryPoint07Abi,
  entryPoint07Address,
  formatUserOperationRequest,
  getUserOperationHash,
  toSmartAccount,
  type SmartAccount,
  type UserOperation,
} from 'viem/account-abstraction';
import { generateMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { encodeSignature, loadKeyTree, publicSeed, signWithLeaf, LEN, type KeyId, type KeyTree } from '@quanta/sdk';
import { FACTORY, accountAbi, accountAddress, factoryAbi } from './contracts.ts';
import { confirmCode, linkCode, normalizeCode, type DeviceKey } from './pairing.ts';

export const HEIGHT = 10; // 1024 signatures per key tree
export const ROTATE_BELOW = 64;
/** Leaves at the end of every tree that only a rotation may use. */
export const RESERVE = 4;
export const MAX_SLOTS = 16;
const SEND_LIMIT = (1 << HEIGHT) - RESERVE;
// A restore signs with the recovery tree at nextLeaf + margin + jitter: the
// margin covers operations still in flight from before, the jitter makes two
// restores started at once pick different leaves. Each restore also rotates
// the recovery key, so a recovery tree signs at most twice in its life.
const RESTORE_MARGIN = 32;
const RESTORE_JITTER = 512;
const MAX_EPOCH_SEARCH = 4096;
const PBKDF2_ITERATIONS = 600_000;
const API = import.meta.env.VITE_API_BASE || '';
const LOOKBACK = 500_000n; // blocks scanned for a receipt, about three days on ApeChain
const PENDING_HOLD_MS = 3 * 60_000;

// Ceilings on what the relayer may ask for. Our own relayer stays well below
// these; anything above is treated as an attempt to drain the account in fees.
const MAX_PVG = 250_000n;
const MAX_VGL_DEPLOYED = 400_000n;
const MAX_VGL_WITH_DEPLOY = 1_800_000n;
const MAX_CGL = 3_000_000n;

export const publicClient = createPublicClient({ chain: apeChain, transport: http() });
const bundler = createBundlerClient({
  client: publicClient,
  transport: http(`${API}/api/relay`),
  userOperation: {
    // ApeChain's base fee barely moves and priority fees are ignored, so the
    // default 2x headroom only inflates the prefund the account must hold.
    async estimateFeesPerGas() {
      const { baseFeePerGas } = await publicClient.getBlock();
      return { maxFeePerGas: ((baseFeePerGas ?? 0n) * 5n) / 4n, maxPriorityFeePerGas: 0n };
    },
  },
});

type Sealed = { salt: string; iv: string; ct: string };
type Call = { to: Address; value?: bigint; data?: Hex };

interface Setup {
  /** The 24 word entropy, sealed. Wiped once setup lands. */
  vault: Sealed;
  /** Recovery tree that signs the setup operation. */
  epoch: number;
  leaves: string;
  /** Leaf the setup operation signs with. */
  leaf: number;
  /** Restore only: rotate recovery to this key and remove every other device. */
  rotateTo?: DeviceKey;
  removeOthers?: boolean;
}

interface Stored {
  v: 3;
  address: Address;
  /** Slot this device signs from, 0 until setup assigns one. */
  slot: number;
  epoch: number;
  leaves: string; // base64, public data
  /** Epoch 0 recovery key, which the address commits to. */
  recovery: DeviceKey;
  vault: Sealed; // this device's secret
  setup?: Setup;
}

export interface Activity {
  kind: 'send' | 'rotate' | 'setup' | 'link' | 'remove';
  userOpHash: Hex;
  nonce?: string;
  to?: Address;
  value?: string;
  time: number;
  status: 'pending' | 'success' | 'failed';
  txHash?: Hex;
}

export interface Session {
  address: Address;
  slot: number;
  epoch: number;
  tree: KeyTree;
  secret: Uint8Array;
  recovery: DeviceKey;
  setup?: { master: Uint8Array; tree: KeyTree; leaf: number; rotateTo?: DeviceKey; removeOthers?: boolean };
}

export interface Device {
  slot: number;
  root: Hex;
  pkSeed: Hex;
  nextLeaf: number;
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const normalize = (m: string) => m.trim().toLowerCase().split(/\s+/).join(' ');
/** Key trees are bound to this chain and height, see sdk KeyId. */
const keyId = (epoch: number): KeyId => ({ chainId: apeChain.id, epoch, height: HEIGHT });
const pub = (t: KeyTree): DeviceKey => ({ root: bytesToHex(t.root), pkSeed: bytesToHex(t.pkSeed), height: t.height });

export const newMnemonic = () => generateMnemonic(wordlist, 256);
export const isValidMnemonic = (m: string) => validateMnemonic(normalize(m), wordlist);

// ---------- storage ----------
//
// One IndexedDB database for everything, the same in a web page, an installed
// web app and the extension. Transactions are serialised by the browser
// process across tabs, and strict durability commits to disk before resolving.

let db: Promise<IDBDatabase> | undefined;
function idb() {
  return (db ??= new Promise((resolve, reject) => {
    const req = indexedDB.open('quanta', 2);
    req.onupgradeneeded = () => {
      for (const s of ['floor', 'kv']) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  }));
}

async function tx<T>(store: 'floor' | 'kv', mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const t = (await idb()).transaction(store, mode, { durability: 'strict' });
  const req = fn(t.objectStore(store));
  return new Promise((resolve, reject) => {
    t.oncomplete = () => resolve(req.result);
    t.onerror = t.onabort = () => reject(t.error ?? new Error('Storage failed'));
  });
}

const kvGet = <T>(k: string) => tx('kv', 'readonly', (s) => s.get(k)) as Promise<T | undefined>;
const kvSet = (k: string, v: unknown) => tx('kv', 'readwrite', (s) => s.put(v, k));
const load = () => kvGet<Stored>('wallet');
const save = (s: Stored) => kvSet('wallet', s);

export const hasWallet = async () => (await load()) !== undefined;

/** Ask the browser not to evict our storage (matters most on iOS). */
export const persistStorage = () => navigator.storage?.persist?.().catch(() => false);

// ---------- leaf counters ----------

const withSigner = <T>(fn: () => Promise<T>) => navigator.locks.request('quanta-signer', fn) as Promise<T>;
const floorKey = (address: Address, pkSeed: Hex) => `${address.toLowerCase()}:${pkSeed.toLowerCase()}`;

async function getFloor(address: Address, pkSeed: Hex): Promise<number> {
  return ((await tx('floor', 'readonly', (s) => s.get(floorKey(address, pkSeed)))) as number | undefined) ?? 0;
}

/** Only ever raises. Callers must hold the signer lock. */
async function raiseFloor(address: Address, pkSeed: Hex, next: number) {
  if (next > (await getFloor(address, pkSeed))) await tx('floor', 'readwrite', (s) => s.put(next, floorKey(address, pkSeed)));
}

export async function remaining(session: Session) {
  return (1 << HEIGHT) - (await getFloor(session.address, bytesToHex(session.tree.pkSeed)));
}

// ---------- vaults ----------

const bindingOf = (s: Pick<Stored, 'address' | 'recovery'>, label: string) =>
  new TextEncoder().encode(`quanta.v3|${label}|${s.address.toLowerCase()}|${s.recovery.root}|${s.recovery.pkSeed}`);

async function vaultKey(password: string, salt: Uint8Array<ArrayBuffer>) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function seal(secret: Uint8Array, password: string, aad: Uint8Array<ArrayBuffer>): Promise<Sealed> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await vaultKey(password, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, new Uint8Array(secret));
  return { salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}

async function open(v: Sealed, password: string, aad: Uint8Array<ArrayBuffer>) {
  try {
    const key = await vaultKey(password, unb64(v.salt));
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.iv), additionalData: aad }, key, unb64(v.ct)));
  } catch {
    throw new Error('Wrong password');
  }
}

// ---------- keys ----------

function keygen(secret: Uint8Array, epoch: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./keygen.worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (e) => (resolve(e.data), w.terminate());
    w.onerror = (e) => (reject(new Error(e.message)), w.terminate());
    const copy = secret.slice();
    w.postMessage({ master: copy, id: keyId(epoch) }, [copy.buffer]); // transferred, not left behind
  });
}

async function tree(secret: Uint8Array, epoch: number) {
  const leaves = await keygen(secret, epoch);
  return { leaves, tree: loadKeyTree(secret, keyId(epoch), leaves) };
}

/** A fresh device: random secret and its first key tree. */
export async function newDevice() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  return { secret, ...(await tree(secret, 0)) };
}
export type NewDevice = Awaited<ReturnType<typeof newDevice>>;

function findEpoch(secret: Uint8Array, onchainSeed: Hex) {
  for (let e = 0; e < MAX_EPOCH_SEARCH; e++) if (same(bytesToHex(publicSeed(secret, keyId(e))), onchainSeed)) return e;
  return -1;
}

const isDeployed = async (address: Address) => {
  const code = await publicClient.getCode({ address });
  return !!code && code !== '0x';
};

export async function devices(address: Address): Promise<Device[]> {
  if (!(await isDeployed(address))) return [];
  const all = await Promise.all(
    Array.from({ length: MAX_SLOTS }, (_, slot) =>
      publicClient.readContract({ address, abi: accountAbi, functionName: 'keys', args: [BigInt(slot)] }),
    ),
  );
  return all
    .map(([root, pkSeed, nextLeaf], slot) => ({ slot, root, pkSeed, nextLeaf }))
    .filter((d) => BigInt(d.root) !== 0n);
}

async function freeSlot(address: Address) {
  const used = new Set((await devices(address)).map((d) => d.slot));
  for (let s = 1; s < MAX_SLOTS; s++) if (!used.has(s)) return s;
  throw new Error('All 15 device slots are in use. Remove a device first.');
}

const accountNonce = (address: Address, slot: number) =>
  publicClient.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [address, BigInt(slot)] });

// ---------- create, restore, link ----------

/** New wallet: recovery key from the phrase, a fresh key for this device. */
export function createWallet(mnemonic: string, password: string) {
  return setUp(mnemonic, password, false, false);
}

/** Restore from the phrase onto this device. Rotates the recovery key, and optionally removes every other device. */
export function restoreWallet(mnemonic: string, password: string, removeOthers: boolean) {
  return setUp(mnemonic, password, true, removeOthers);
}

async function setUp(mnemonic: string, password: string, restore: boolean, removeOthers: boolean): Promise<Session> {
  const master = mnemonicToEntropy(normalize(mnemonic), wordlist);
  const rec0 = await tree(master, 0);
  const recovery = pub(rec0.tree);
  const address = accountAddress(recovery.root, recovery.pkSeed, HEIGHT);

  let rec = rec0;
  let recEpoch = 0;
  let leaf = 0;
  let rotateTo: DeviceKey | undefined;
  if (restore) {
    if (await isDeployed(address)) {
      const [root, pkSeed, nextLeaf] = await publicClient.readContract({ address, abi: accountAbi, functionName: 'keys', args: [0n] });
      recEpoch = findEpoch(master, pkSeed);
      if (recEpoch < 0) throw new Error('This recovery phrase does not control this account');
      if (recEpoch !== 0) rec = await tree(master, recEpoch);
      if (!same(bytesToHex(rec.tree.root), root)) throw new Error('On chain recovery key does not match this phrase');
      leaf = nextLeaf;
    }
    leaf += RESTORE_MARGIN + (crypto.getRandomValues(new Uint32Array(1))[0] % RESTORE_JITTER);
    rotateTo = pub((await tree(master, recEpoch + 1)).tree);
  }
  if (rec !== rec0) rec0.tree.skSeed.fill(0);

  const device = await newDevice();
  const id = { address, recovery };
  const stored: Stored = {
    v: 3,
    ...id,
    slot: 0,
    epoch: 0,
    leaves: b64(device.leaves),
    vault: await seal(device.secret, password, bindingOf(id, 'device')),
    setup: { vault: await seal(master, password, bindingOf(id, 'setup')), epoch: recEpoch, leaves: b64(rec.leaves), leaf, rotateTo, removeOthers },
  };
  // Everything that can fail is done; only now replace what is stored.
  await save(stored);
  await kvSet('activity', []);
  return {
    address,
    slot: 0,
    epoch: 0,
    tree: device.tree,
    secret: device.secret,
    recovery,
    setup: { master, tree: rec.tree, leaf, rotateTo, removeOthers },
  };
}

/** New device side of linking: publish the public key, get the link code. */
export async function requestLink(device: NewDevice) {
  const key = pub(device.tree);
  const code = linkCode(apeChain.id, key);
  const res = await fetch(`${API}/api/pair`, { method: 'POST', body: JSON.stringify(key) });
  const body = (await res.json()) as { code?: string; error?: string };
  if (!res.ok || body.code !== code) throw new Error(body.error || 'Link server returned an unexpected code');
  return code;
}

export interface LinkOffer {
  address: Address;
  slot: number;
  recovery: DeviceKey;
}

/** New device side: has an existing device registered us yet? */
export async function pollLink(code: string): Promise<LinkOffer | null> {
  const res = await fetch(`${API}/api/pair/${code}`);
  if (!res.ok) return null;
  return ((await res.json()) as { link?: LinkOffer }).link ?? null;
}

/**
 * New device side: accept the offer only if the confirm code the user typed
 * (shown by the existing device, never sent through the server) matches, and
 * the chain really has our key in that slot of that account.
 */
export async function finishLink(device: NewDevice, offer: LinkOffer, typedConfirm: string, password: string): Promise<Session> {
  const key = pub(device.tree);
  if (normalizeCode(typedConfirm) !== confirmCode(offer.address, offer.slot, key)) {
    throw new Error('That code does not match. Check it on your other device.');
  }
  if (!same(accountAddress(offer.recovery.root, offer.recovery.pkSeed, HEIGHT), offer.address)) {
    throw new Error('Link data is inconsistent. Start again.');
  }
  const [root, pkSeed] = await publicClient.readContract({ address: offer.address, abi: accountAbi, functionName: 'keys', args: [BigInt(offer.slot)] });
  if (!same(root, key.root) || !same(pkSeed, key.pkSeed)) throw new Error('This device is not registered on that account yet.');

  const id = { address: offer.address, recovery: offer.recovery };
  await save({
    v: 3,
    ...id,
    slot: offer.slot,
    epoch: 0,
    leaves: b64(device.leaves),
    vault: await seal(device.secret, password, bindingOf(id, 'device')),
  });
  await kvSet('activity', []);
  return { address: offer.address, slot: offer.slot, epoch: 0, tree: device.tree, secret: device.secret, recovery: offer.recovery };
}

/** Existing device side: register the device behind `code`. Returns the confirm code to show. */
export async function linkDevice(session: Session, code: string) {
  code = normalizeCode(code);
  const res = await fetch(`${API}/api/pair/${code}`);
  if (!res.ok) throw new Error('No device is waiting with that code. Codes expire after 15 minutes.');
  const { key } = (await res.json()) as { key: DeviceKey };
  if (linkCode(apeChain.id, key) !== code || key.height !== HEIGHT) throw new Error('Link server returned a key that does not match the code.');
  const slot = await freeSlot(session.address);
  await submit(
    await prepare(session, [selfCall('setKey', [BigInt(slot), key.root, key.pkSeed, HEIGHT])], 'device'),
    { kind: 'link' },
  );
  const offer: LinkOffer = { address: session.address, slot, recovery: session.recovery };
  await fetch(`${API}/api/pair/${code}`, { method: 'POST', body: JSON.stringify(offer) });
  return confirmCode(session.address, slot, key);
}

// ---------- unlock and sync ----------

export async function unlock(password: string): Promise<Session> {
  const s = await load();
  if (!s) throw new Error('No wallet');
  if (!same(accountAddress(s.recovery.root, s.recovery.pkSeed, HEIGHT), s.address)) throw tampered();
  const secret = await open(s.vault, password, bindingOf(s, 'device'));
  const session: Session = {
    address: s.address,
    slot: s.slot,
    epoch: s.epoch,
    tree: loadKeyTree(secret, keyId(s.epoch), unb64(s.leaves)),
    secret,
    recovery: s.recovery,
  };
  if (s.setup) {
    const master = await open(s.setup.vault, password, bindingOf(s, 'setup'));
    const { leaf, rotateTo, removeOthers } = s.setup;
    session.setup = { master, tree: loadKeyTree(master, keyId(s.setup.epoch), unb64(s.setup.leaves)), leaf, rotateTo, removeOthers };
  }
  return session;
}

const tampered = () => new Error('Wallet data on this device was modified. Restore from your recovery phrase.');

export type Status = 'setup' | 'active' | 'removed';

/**
 * Reconcile with the chain: notice that setup landed, follow a rotation of
 * this device's key, detect removal, and raise the leaf floor.
 */
export async function sync(session: Session): Promise<{ session: Session; status: Status }> {
  if (!(await isDeployed(session.address))) return { session, status: session.setup ? 'setup' : 'removed' };
  const own = (await devices(session.address)).find((d) => ownEpoch(session, d.pkSeed) >= 0);
  if (!own) return { session, status: session.setup ? 'setup' : 'removed' };

  if (session.setup || own.slot !== session.slot) {
    // Setup landed (possibly finished by an earlier session): drop the phrase.
    const s = (await load())!;
    delete s.setup;
    s.slot = own.slot;
    await save(s);
    if (session.setup) {
      session.setup.master.fill(0);
      session.setup.tree.skSeed.fill(0);
    }
    session = { ...session, slot: own.slot, setup: undefined };
  }
  const epoch = ownEpoch(session, own.pkSeed);
  if (epoch !== session.epoch) {
    // A rotation from this device landed after the app last saw it.
    const t = await tree(session.secret, epoch);
    if (!same(bytesToHex(t.tree.root), own.root)) throw tampered();
    await save({ ...(await load())!, epoch, leaves: b64(t.leaves) });
    session.tree.skSeed.fill(0);
    session = { ...session, epoch, tree: t.tree };
  }
  const { address } = session;
  const seed = bytesToHex(session.tree.pkSeed);
  await withSigner(() => raiseFloor(address, seed, own.nextLeaf));
  return { session, status: 'active' };
}

/** Epoch of this device's secret that produced `pkSeed`, looking a few rotations ahead, or -1. */
function ownEpoch(session: Session, pkSeed: Hex) {
  for (let e = session.epoch; e <= session.epoch + 4; e++) if (same(bytesToHex(publicSeed(session.secret, keyId(e))), pkSeed)) return e;
  return -1;
}

export function lock(session: Session) {
  session.secret.fill(0);
  session.tree.skSeed.fill(0);
  session.setup?.master.fill(0);
  session.setup?.tree.skSeed.fill(0);
}

// ---------- account ----------

function checkGas(op: Pick<UserOperation<'0.7'>, 'preVerificationGas' | 'verificationGasLimit' | 'callGasLimit' | 'factory' | 'paymaster'>) {
  if (
    op.paymaster ||
    op.preVerificationGas > MAX_PVG ||
    op.verificationGasLimit > (op.factory ? MAX_VGL_WITH_DEPLOY : MAX_VGL_DEPLOYED) ||
    op.callGasLimit > MAX_CGL
  ) {
    throw new Error('The relayer asked for an unusually high fee. Nothing was signed.');
  }
}

type Signer = 'device' | 'recovery' | 'rotation';

async function toQuantaAccount(session: Session, signer: Signer): Promise<SmartAccount> {
  const recovery = signer === 'recovery';
  if (recovery && !session.setup) throw new Error('Setup is already complete');
  const t = recovery ? session.setup!.tree : session.tree;
  const slot = recovery ? 0 : session.slot;
  const seed = bytesToHex(t.pkSeed);
  if (!recovery && slot === 0) throw new Error('This device is not active yet');

  return toSmartAccount({
    client: publicClient,
    entryPoint: { abi: entryPoint07Abi, address: entryPoint07Address, version: '0.7' },
    async getAddress() {
      return session.address;
    },
    // One sequential nonce lane per slot: two operations from the same signer
    // can never both land, so a retry replaces the first instead of paying
    // twice, while different devices never block each other.
    async getNonce() {
      return accountNonce(session.address, slot);
    },
    async getFactoryArgs() {
      return {
        factory: FACTORY,
        factoryData: encodeFunctionData({
          abi: factoryAbi,
          functionName: 'createAccount',
          args: [session.recovery.root, session.recovery.pkSeed, HEIGHT],
        }),
      };
    },
    async encodeCalls(calls) {
      if (calls.length === 1) {
        return encodeFunctionData({
          abi: accountAbi,
          functionName: 'execute',
          args: [calls[0].to, calls[0].value ?? 0n, calls[0].data ?? '0x'],
        });
      }
      return encodeFunctionData({
        abi: accountAbi,
        functionName: 'executeBatch',
        args: [calls.map((c) => ({ target: c.to, value: c.value ?? 0n, data: c.data ?? '0x' }))],
      });
    },
    async getStubSignature() {
      // Right size, wrong content, only for gas estimation. Uses the next leaf
      // so validation runs the full verification path a real signature would.
      const zero = new Uint8Array(32);
      const leaf = Math.min(await getFloor(session.address, seed), (1 << HEIGHT) - 1);
      return bytesToHex(encodeSignature({ leaf, ots: Array(LEN).fill(zero), path: Array(HEIGHT).fill(zero) }, slot));
    },
    async signUserOperation(params) {
      const { chainId = apeChain.id, ...op } = params;
      checkGas(op);
      const hash = getUserOperationHash({
        chainId,
        entryPointAddress: entryPoint07Address,
        entryPointVersion: '0.7',
        userOperation: { ...op, sender: session.address },
      });
      return withSigner(async () => {
        const now = await load();
        if (!now || !same(now.address, session.address) || (!recovery && (now.epoch !== session.epoch || now.slot !== slot))) {
          throw new Error('Wallet changed in another tab. Reload to continue.');
        }
        if (recovery) await raiseFloor(session.address, seed, session.setup!.leaf);
        const n = await getFloor(session.address, seed);
        if (n >= (signer === 'device' ? SEND_LIMIT : 1 << HEIGHT)) {
          throw new Error(signer === 'device' ? 'Only the keys reserved for rotation are left. Rotate your key first.' : 'Key tree exhausted');
        }
        await raiseFloor(session.address, seed, n + 1); // on disk before the signature exists
        return bytesToHex(encodeSignature(signWithLeaf(t, n, hexToBytes(hash)), slot));
      });
    },
    async signMessage() {
      throw new Error('Quanta accounts do not sign messages (no ERC 1271)');
    },
    async signTypedData() {
      throw new Error('Quanta accounts do not sign typed data (no ERC 1271)');
    },
  });
}

const selfCall = <F extends 'setKey' | 'removeKey'>(fn: F, args: readonly unknown[]): Call => ({
  to: '0x' as Address, // replaced with the account address in prepare
  data: encodeFunctionData({ abi: accountAbi, functionName: fn, args } as never),
});

export const activity = async (): Promise<Activity[]> => (await kvGet<Activity[]>('activity')) ?? [];
async function record(a: Activity) {
  const list = await activity();
  const i = list.findIndex((x) => x.userOpHash === a.userOpHash);
  if (i >= 0) list[i] = a;
  else list.unshift(a);
  await kvSet('activity', list.slice(0, 100));
}
const forget = async (hash: Hex) => kvSet('activity', (await activity()).filter((x) => x.userOpHash !== hash));

function friendly(e: unknown): Error {
  const text = String((e as { details?: string }).details || (e as Error).message || e);
  if (text.includes('AA21')) return new Error('Not enough APE to cover the network fee.');
  if (text.includes('AA25')) return new Error('Another transaction from this device is in flight. Try again shortly.');
  if (text.includes('already pending')) return new Error('Wait for your previous transaction to confirm.');
  return e instanceof Error ? e : new Error(text);
}

async function findOp(hash: Hex, fromBlock: bigint) {
  const [log] = await publicClient.getContractEvents({
    address: entryPoint07Address,
    abi: entryPoint07Abi,
    eventName: 'UserOperationEvent',
    args: { userOpHash: hash },
    fromBlock: fromBlock > 0n ? fromBlock : 0n,
  });
  return log && { success: log.args.success === true, txHash: log.transactionHash };
}

/** Settle pending activity from the chain. A used nonce means landed or replaced. */
export async function reconcile(session: Session) {
  const pending = (await activity()).filter((a) => a.status === 'pending');
  if (pending.length === 0) return;
  const latest = await publicClient.getBlockNumber();
  for (const a of pending) {
    if (a.nonce !== undefined) {
      const n = BigInt(a.nonce);
      if (n >= (await accountNonce(session.address, Number(n >> 64n)))) continue;
    }
    const r = await findOp(a.userOpHash, latest - LOOKBACK);
    if (r) await record({ ...a, ...r, status: r.success ? 'success' : 'failed' });
    else if (a.nonce !== undefined) await record({ ...a, status: 'failed' });
  }
}

export interface Prepared {
  account: SmartAccount;
  op: UserOperation<'0.7'>;
  /** Most the network fee can be, in wei. */
  maxFee: bigint;
}

async function prepare(session: Session, calls: Call[], signer: Signer): Promise<Prepared> {
  await reconcile(session).catch(() => {});
  if ((await activity()).some((a) => a.status === 'pending' && Date.now() - a.time < PENDING_HOLD_MS)) {
    throw new Error('Your last transaction is still confirming. Check Activity, then try again.');
  }
  calls = calls.map((c) => (c.to === '0x' ? { ...c, to: session.address } : c));
  const account = await toQuantaAccount(session, signer);
  const op = (await bundler.prepareUserOperation({ account, calls }).catch((e) => {
    throw friendly(e);
  })) as UserOperation<'0.7'>;
  checkGas(op);
  const maxFee = (op.preVerificationGas + op.verificationGasLimit + op.callGasLimit) * op.maxFeePerGas;
  return { account, op, maxFee };
}

async function submit({ account, op }: Prepared, entry: Pick<Activity, 'kind' | 'to' | 'value'>) {
  const userOpHash = getUserOperationHash({
    chainId: apeChain.id,
    entryPointAddress: entryPoint07Address,
    entryPointVersion: '0.7',
    userOperation: op,
  });
  const signature = await account.signUserOperation(op);
  const from = (await publicClient.getBlockNumber()) - 5n;
  const a: Activity = { ...entry, userOpHash, nonce: op.nonce.toString(), time: Date.now(), status: 'pending' };
  await record(a);
  const returned = await bundler
    .request({ method: 'eth_sendUserOperation', params: [formatUserOperationRequest({ ...op, signature }), entryPoint07Address] }, { retryCount: 0 })
    .catch(async (e) => {
      await forget(userOpHash);
      throw friendly(e);
    });
  if (!same(returned, userOpHash)) throw new Error('The relayer answered for a different operation. Check Activity.');

  // Wait for the EntryPoint event ourselves rather than trusting a relayer receipt.
  for (let i = 0; i < 60; i++) {
    const r = await findOp(userOpHash, from).catch(() => undefined);
    if (r) {
      await record({ ...a, ...r, status: r.success ? 'success' : 'failed' });
      if (!r.success) throw new Error('Transaction reverted');
      return r.txHash;
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
  throw new Error('Submitted but not confirmed yet. Check Activity before sending again.');
}

/**
 * Finish setup: one operation signed by the recovery key that deploys the
 * account if needed and registers this device. A restore also rotates the
 * recovery key and can remove every other device.
 */
export async function finishSetup(session: Session): Promise<Session> {
  const setup = session.setup;
  if (!setup) return session;
  const others = await devices(session.address);
  const slot = await freeSlot(session.address);
  const k = pub(session.tree);
  const calls: Call[] = [];
  if (setup.rotateTo) calls.push(selfCall('setKey', [0n, setup.rotateTo.root, setup.rotateTo.pkSeed, HEIGHT]));
  if (setup.removeOthers) for (const d of others) if (d.slot !== 0) calls.push(selfCall('removeKey', [BigInt(d.slot)]));
  calls.push(selfCall('setKey', [BigInt(slot), k.root, k.pkSeed, HEIGHT]));
  await submit(await prepare(session, calls, 'recovery'), { kind: 'setup' });
  return (await sync(session)).session;
}

export function prepareSend(session: Session, to: Address, value: bigint) {
  return prepare(session, [{ to, value }], 'device');
}

export function send(p: Prepared, to: Address, value: bigint) {
  return submit(p, { kind: 'send', to, value: value.toString() });
}

/** Remove another device, for example a lost phone. */
export async function removeDevice(session: Session, slot: number) {
  if (slot === session.slot || slot === 0) throw new Error('Can not remove this device or the recovery key');
  await submit(await prepare(session, [selfCall('removeKey', [BigInt(slot)])], 'device'), { kind: 'remove' });
}

/** Move this device to a fresh key tree. Signed by the current tree, so do it before it runs out. */
export async function rotate(session: Session): Promise<Session> {
  const epoch = session.epoch + 1; // this device's secret is ours alone, so the next epoch is always unused
  const t = await tree(session.secret, epoch);
  const k = pub(t.tree);
  await submit(
    await prepare(session, [selfCall('setKey', [BigInt(session.slot), k.root, k.pkSeed, HEIGHT])], 'rotation'),
    { kind: 'rotate' },
  );
  await save({ ...(await load())!, epoch, leaves: b64(t.leaves) });
  session.tree.skSeed.fill(0);
  return { ...session, epoch, tree: t.tree };
}

/**
 * Spendable APE: the account balance plus its EntryPoint deposit. Unused
 * prefund is refunded to the deposit, and future fees are drawn from it first.
 */
export async function balance(address: Address) {
  const [native, deposit] = await Promise.all([
    publicClient.getBalance({ address }),
    publicClient.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'balanceOf', args: [address] }),
  ]);
  return native + deposit;
}
