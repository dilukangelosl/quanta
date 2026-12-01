// Wallet core: vault encryption, key tree lifecycle and the ERC 4337 account.
//
// Security rules this file enforces:
//  * The master secret only exists decrypted in memory while unlocked.
//  * Every leaf counter write is max(stored, new), happens under one cross tab
//    Web Lock, and lands in IndexedDB before a signature is computed. Counters
//    are kept per account and per epoch and survive restore, so a leaf can never
//    be handed out twice, whatever the RPC, the relayer or another tab says.
//  * The vault is bound to the account address and epoch 0 key, so tampered
//    local storage can not swap the deposit address.
//  * The account address, the user operation hash and the receipt are computed
//    or checked locally, never taken on trust from an RPC or the relayer.
//  * Gas limits suggested by the relayer are capped before anything is signed.
import {
  bytesToHex,
  concat,
  createPublicClient,
  encodeAbiParameters,
  encodeFunctionData,
  getContractAddress,
  hexToBytes,
  http,
  pad,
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
import { encodeSignature, loadKeyTree, publicSeed, signWithLeaf, LEN, type KeyTree } from '@quanta/sdk';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';
import { FACTORY, accountAbi, factoryAbi } from './contracts.ts';

export const HEIGHT = 10; // 1024 signatures per key tree
export const ROTATE_BELOW = 64;
/** Leaves at the end of every tree that only a rotation may use. */
export const RESERVE = 4;
const SEND_LIMIT = (1 << HEIGHT) - RESERVE;
const RESTORE_MARGIN = 32; // leaves skipped after a restore, see SECURITY.md
const MAX_EPOCH_SEARCH = 4096;
const PBKDF2_ITERATIONS = 600_000;
const STORE = 'quanta.wallet.v1';
const LEGACY_LEAF = 'quanta.leaf.v1';
const ACTIVITY = 'quanta.activity.v1';
const RELAYER_URL = import.meta.env.VITE_RELAYER_URL || '/api/relay';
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
  transport: http(RELAYER_URL),
  userOperation: {
    // ApeChain's base fee barely moves and priority fees are ignored, so the
    // default 2x headroom only inflates the prefund the account must hold.
    async estimateFeesPerGas() {
      const { baseFeePerGas } = await publicClient.getBlock();
      return { maxFeePerGas: ((baseFeePerGas ?? 0n) * 5n) / 4n, maxPriorityFeePerGas: 0n };
    },
  },
});

interface Stored {
  v: 1;
  address: Address;
  initialRoot: Hex;
  initialPkSeed: Hex;
  epoch: number;
  leaves: string; // base64, public data
  vault: { salt: string; iv: string; ct: string; bound?: true };
}

export interface Activity {
  kind: 'send' | 'rotate';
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
  epoch: number;
  tree: KeyTree;
  master: Uint8Array;
}

const b64 = (b: Uint8Array) => btoa(String.fromCharCode(...b));
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const load = (): Stored | null => JSON.parse(localStorage.getItem(STORE) || 'null');
const save = (s: Stored) => localStorage.setItem(STORE, JSON.stringify(s));
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export const hasWallet = () => load() !== null;
export const newMnemonic = () => generateMnemonic(wordlist, 256);
export const isValidMnemonic = (m: string) => validateMnemonic(normalize(m), wordlist);
const normalize = (m: string) => m.trim().toLowerCase().split(/\s+/).join(' ');

// ---------- leaf counters ----------
//
// IndexedDB rather than localStorage: transactions are serialised by the
// browser process across tabs, and a strict durability commit is on disk
// before we sign. Keys are "<address>:<epoch>", values the next free leaf.

let db: Promise<IDBDatabase> | undefined;
function idb() {
  return (db ??= new Promise((resolve, reject) => {
    const req = indexedDB.open('quanta', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('floor');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  }));
}

async function floorTx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const tx = (await idb()).transaction('floor', mode, { durability: 'strict' });
  const req = fn(tx.objectStore('floor'));
  return new Promise((resolve, reject) => {
    tx.oncomplete = () => resolve(req.result);
    tx.onerror = tx.onabort = () => reject(tx.error ?? new Error('Could not save key counter'));
  });
}

const floorKey = (address: Address, epoch: number) => `${address.toLowerCase()}:${epoch}`;
const withSigner = <T>(fn: () => Promise<T>) => navigator.locks.request('quanta-signer', fn) as Promise<T>;

async function getFloor(address: Address, epoch: number): Promise<number> {
  return ((await floorTx('readonly', (s) => s.get(floorKey(address, epoch)))) as number | undefined) ?? 0;
}

/** Only ever raises. Callers must hold the signer lock. */
async function raiseFloor(address: Address, epoch: number, next: number) {
  const current = await getFloor(address, epoch);
  if (next > current) await floorTx('readwrite', (s) => s.put(next, floorKey(address, epoch)));
}

async function knownEpochs(address: Address): Promise<number[]> {
  const p = `${address.toLowerCase()}:`;
  const keys = await floorTx('readonly', (s) => s.getAllKeys(IDBKeyRange.bound(p, p + '￿')));
  return keys.map((k) => Number(String(k).slice(p.length)));
}

export async function remaining(session: Session) {
  return (1 << HEIGHT) - (await getFloor(session.address, session.epoch));
}

// ---------- vault ----------

type Identity = Pick<Stored, 'address' | 'initialRoot' | 'initialPkSeed'>;
const bindingOf = (s: Identity) =>
  new TextEncoder().encode(`quanta.v1|${s.address.toLowerCase()}|${s.initialRoot}|${s.initialPkSeed}`);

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

async function seal(master: Uint8Array, password: string, id: Identity): Promise<Stored['vault']> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await vaultKey(password, salt);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: bindingOf(id) }, key, new Uint8Array(master));
  return { salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)), bound: true };
}

async function open(vault: Stored['vault'], password: string, id?: Identity) {
  try {
    const key = await vaultKey(password, unb64(vault.salt));
    const params: AesGcmParams = { name: 'AES-GCM', iv: unb64(vault.iv) };
    if (id) params.additionalData = bindingOf(id);
    return new Uint8Array(await crypto.subtle.decrypt(params, key, unb64(vault.ct)));
  } catch {
    throw new Error('Wrong password');
  }
}

// ---------- keys ----------

function keygen(master: Uint8Array, epoch: number): Promise<Uint8Array> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL('./keygen.worker.ts', import.meta.url), { type: 'module' });
    w.onmessage = (e) => (resolve(e.data), w.terminate());
    w.onerror = (e) => (reject(new Error(e.message)), w.terminate());
    const copy = master.slice();
    w.postMessage({ master: copy, epoch, height: HEIGHT }, [copy.buffer]); // transferred, not left behind
  });
}

/** CREATE2 address from the epoch 0 key, computed locally. */
function predictAddress(root: Hex, pkSeed: Hex): Address {
  const args = encodeAbiParameters(
    [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint8' }],
    [entryPoint07Address, root, pkSeed, HEIGHT],
  );
  return getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt: pad('0x0'), bytecode: concat([ACCOUNT_INIT_CODE, args]) });
}

interface ChainState {
  deployed: boolean;
  root?: Hex;
  pkSeed?: Hex;
  nextLeaf: number;
}

async function chainState(address: Address): Promise<ChainState> {
  const code = await publicClient.getCode({ address });
  if (!code || code === '0x') return { deployed: false, nextLeaf: 0 };
  const read = <T>(functionName: 'root' | 'pkSeed' | 'nextLeaf') =>
    publicClient.readContract({ address, abi: accountAbi, functionName }) as Promise<T>;
  const [root, pkSeed, nextLeaf] = await Promise.all([read<Hex>('root'), read<Hex>('pkSeed'), read<number>('nextLeaf')]);
  return { deployed: true, root, pkSeed, nextLeaf };
}

const accountNonce = (address: Address) =>
  publicClient.readContract({
    address: entryPoint07Address,
    abi: entryPoint07Abi,
    functionName: 'getNonce',
    args: [address, 0n],
  });

// ---------- lifecycle ----------

export async function createWallet(mnemonic: string, password: string, restore: boolean): Promise<Session> {
  const master = mnemonicToEntropy(normalize(mnemonic), wordlist);
  const leaves0 = await keygen(master, 0);
  const tree0 = loadKeyTree(master, 0, HEIGHT, leaves0);
  const id: Identity = {
    address: predictAddress(bytesToHex(tree0.root), bytesToHex(tree0.pkSeed)),
    initialRoot: bytesToHex(tree0.root),
    initialPkSeed: bytesToHex(tree0.pkSeed),
  };

  let epoch = 0;
  let leaves = leaves0;
  let floor = 0;
  let tree = tree0;
  if (restore) {
    const state = await chainState(id.address);
    if (state.deployed) {
      epoch = findEpoch(master, state.pkSeed!);
      if (epoch !== 0) {
        leaves = await keygen(master, epoch);
        tree0.skSeed.fill(0);
        tree = loadKeyTree(master, epoch, HEIGHT, leaves);
      }
      if (!same(bytesToHex(tree.root), state.root!)) throw new Error('On chain key does not match this phrase');
    }
    // Operations signed on the old device may still be in flight, so skip
    // ahead. Never skip into the leaves held back for rotation.
    floor = Math.max(state.nextLeaf, Math.min(state.nextLeaf + RESTORE_MARGIN, SEND_LIMIT));
  }

  // Everything that can fail is done; only now replace what is stored.
  const vault = await seal(master, password, id);
  await withSigner(() => raiseFloor(id.address, epoch, floor));
  save({ v: 1, ...id, epoch, leaves: b64(leaves), vault });
  localStorage.setItem(ACTIVITY, '[]');
  return { address: id.address, epoch, tree, master };
}

function findEpoch(master: Uint8Array, onchainSeed: Hex) {
  for (let e = 0; e < MAX_EPOCH_SEARCH; e++) if (same(bytesToHex(publicSeed(master, e)), onchainSeed)) return e;
  throw new Error('This recovery phrase does not control this account');
}

export async function unlock(password: string): Promise<Session> {
  const s = load();
  if (!s) throw new Error('No wallet');
  if (!same(predictAddress(s.initialRoot, s.initialPkSeed), s.address)) throw tampered();
  let master: Uint8Array;
  if (s.vault.bound) {
    master = await open(s.vault, password, s);
  } else {
    // Vault sealed before address binding: prove the stored key once, then reseal.
    master = await open(s.vault, password);
    const tree0 = loadKeyTree(master, 0, HEIGHT, await keygen(master, 0));
    const ok = same(bytesToHex(tree0.root), s.initialRoot) && same(bytesToHex(tree0.pkSeed), s.initialPkSeed);
    tree0.skSeed.fill(0);
    if (!ok) throw tampered();
    save({ ...s, vault: await seal(master, password, s) });
  }
  const legacy = localStorage.getItem(LEGACY_LEAF);
  if (legacy) {
    const l = JSON.parse(legacy) as { epoch: number; next: number };
    await withSigner(() => raiseFloor(s.address, l.epoch, l.next));
    localStorage.removeItem(LEGACY_LEAF);
  }
  return { address: s.address, epoch: s.epoch, tree: loadKeyTree(master, s.epoch, HEIGHT, unb64(s.leaves)), master };
}

const tampered = () => new Error('Wallet data in this browser was modified. Restore from your recovery phrase.');

/**
 * Reconcile local state with the chain: follow a rotation that landed after
 * the app closed, check the on chain key is ours, and raise the leaf floor.
 */
export async function sync(session: Session): Promise<Session> {
  const state = await chainState(session.address);
  if (!state.deployed) return session;
  if (!same(state.pkSeed!, bytesToHex(session.tree.pkSeed))) {
    const epoch = findEpoch(session.master, state.pkSeed!);
    const leaves = await keygen(session.master, epoch);
    const tree = loadKeyTree(session.master, epoch, HEIGHT, leaves);
    if (!same(bytesToHex(tree.root), state.root!)) throw new Error('On chain key does not match this wallet');
    save({ ...load()!, epoch, leaves: b64(leaves) });
    session.tree.skSeed.fill(0);
    session = { ...session, epoch, tree };
  } else if (!same(bytesToHex(session.tree.root), state.root!)) {
    throw tampered();
  }
  const { address, epoch } = session;
  await withSigner(() => raiseFloor(address, epoch, state.nextLeaf));
  return session;
}

export function lock(session: Session) {
  session.master.fill(0);
  session.tree.skSeed.fill(0);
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

async function toQuantaAccount(session: Session, rotation: boolean): Promise<SmartAccount> {
  const s = load()!;
  return toSmartAccount({
    client: publicClient,
    entryPoint: { abi: entryPoint07Abi, address: entryPoint07Address, version: '0.7' },
    async getAddress() {
      return session.address;
    },
    // One sequential nonce lane: two operations can never both land, so a
    // retry after an unclear failure replaces the first instead of paying twice.
    async getNonce() {
      return accountNonce(session.address);
    },
    async getFactoryArgs() {
      return {
        factory: FACTORY,
        factoryData: encodeFunctionData({
          abi: factoryAbi,
          functionName: 'createAccount',
          args: [s.initialRoot, s.initialPkSeed, HEIGHT, 0n],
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
      const leaf = Math.min(await getFloor(session.address, session.epoch), (1 << HEIGHT) - 1);
      return bytesToHex(encodeSignature({ leaf, ots: Array(LEN).fill(zero), path: Array(HEIGHT).fill(zero) }));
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
        const now = load();
        if (!now || now.epoch !== session.epoch || !same(now.address, session.address)) {
          throw new Error('Wallet changed in another tab. Reload to continue.');
        }
        const n = await getFloor(session.address, session.epoch);
        if (n >= (rotation ? 1 << HEIGHT : SEND_LIMIT)) {
          throw new Error(rotation ? 'Key tree exhausted' : 'Only the keys reserved for rotation are left. Rotate your key first.');
        }
        await raiseFloor(session.address, session.epoch, n + 1); // on disk before the signature exists
        return bytesToHex(encodeSignature(signWithLeaf(session.tree, n, hexToBytes(hash))));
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

export const activity = (): Activity[] => JSON.parse(localStorage.getItem(ACTIVITY) || '[]');
function record(a: Activity) {
  const list = activity();
  const i = list.findIndex((x) => x.userOpHash === a.userOpHash);
  if (i >= 0) list[i] = a;
  else list.unshift(a);
  localStorage.setItem(ACTIVITY, JSON.stringify(list.slice(0, 100)));
}
const forget = (hash: Hex) =>
  localStorage.setItem(ACTIVITY, JSON.stringify(activity().filter((x) => x.userOpHash !== hash)));

function friendly(e: unknown): Error {
  const text = String((e as { details?: string }).details || (e as Error).message || e);
  if (text.includes('AA21')) return new Error('Not enough APE to cover the network fee.');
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

/**
 * Settle pending activity from the chain. An entry whose nonce has been used
 * either landed (its event exists) or was replaced by another operation.
 */
export async function reconcile(address: Address) {
  const pending = activity().filter((a) => a.status === 'pending');
  if (pending.length === 0) return;
  const [nonce, latest] = await Promise.all([accountNonce(address), publicClient.getBlockNumber()]);
  for (const a of pending) {
    if (a.nonce !== undefined && BigInt(a.nonce) >= nonce) continue;
    const r = await findOp(a.userOpHash, latest - LOOKBACK);
    if (r) record({ ...a, ...r, status: r.success ? 'success' : 'failed' });
    else if (a.nonce !== undefined) record({ ...a, status: 'failed' });
  }
}

export interface Prepared {
  account: SmartAccount;
  op: UserOperation<'0.7'>;
  /** Most the network fee can be, in wei. */
  maxFee: bigint;
}

async function prepare(session: Session, calls: { to: Address; value?: bigint; data?: Hex }[], rotation: boolean): Promise<Prepared> {
  await reconcile(session.address).catch(() => {});
  if (activity().some((a) => a.status === 'pending' && Date.now() - a.time < PENDING_HOLD_MS)) {
    throw new Error('Your last transaction is still confirming. Check Activity, then try again.');
  }
  const account = await toQuantaAccount(session, rotation);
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
  record(a);
  const returned = await bundler
    .request({ method: 'eth_sendUserOperation', params: [formatUserOperationRequest({ ...op, signature }), entryPoint07Address] }, { retryCount: 0 })
    .catch((e) => {
      forget(userOpHash);
      throw friendly(e);
    });
  if (!same(returned, userOpHash)) throw new Error('The relayer answered for a different operation. Check Activity.');

  // Wait for the EntryPoint event ourselves rather than trusting a relayer receipt.
  for (let i = 0; i < 60; i++) {
    const r = await findOp(userOpHash, from).catch(() => undefined);
    if (r) {
      record({ ...a, ...r, status: r.success ? 'success' : 'failed' });
      if (!r.success) throw new Error('Transaction reverted');
      return r.txHash;
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
  throw new Error('Submitted but not confirmed yet. Check Activity before sending again.');
}

export function prepareSend(session: Session, to: Address, value: bigint) {
  return prepare(session, [{ to, value }], false);
}

export function send(p: Prepared, to: Address, value: bigint) {
  return submit(p, { kind: 'send', to, value: value.toString() });
}

/** Move to a fresh key tree. Signed by the current tree, so do it before it runs out. */
export async function rotate(session: Session): Promise<Session> {
  // Never reuse an epoch: its one time keys may already have signed something.
  const epoch = Math.max(session.epoch, ...(await knownEpochs(session.address))) + 1;
  const leaves = await keygen(session.master, epoch);
  const tree = loadKeyTree(session.master, epoch, HEIGHT, leaves);
  const call = {
    to: session.address,
    data: encodeFunctionData({
      abi: accountAbi,
      functionName: 'rotateKey',
      args: [bytesToHex(tree.root), bytesToHex(tree.pkSeed), HEIGHT],
    }),
  };
  await submit(await prepare(session, [call], true), { kind: 'rotate' });
  // Mark the epoch as used so a later rotation skips past it.
  await withSigner(() => floorTx('readwrite', (s) => s.add(0, floorKey(session.address, epoch))).catch(() => undefined));
  save({ ...load()!, epoch, leaves: b64(leaves) });
  session.tree.skSeed.fill(0);
  return { ...session, epoch, tree };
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
