// Wallet core: vault encryption, key tree lifecycle and the ERC 4337 account.
//
// Security rules this file enforces:
//  * The master secret only exists decrypted in memory while unlocked.
//  * A leaf is reserved in localStorage, under a cross tab Web Lock, before the
//    signature over it is computed. Leaves only ever move forward.
//  * The account address and the user operation hash are computed locally,
//    never taken from an RPC or the relayer.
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
  getUserOperationHash,
  toSmartAccount,
  type SmartAccount,
} from 'viem/account-abstraction';
import { generateMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { encodeSignature, loadKeyTree, publicSeed, signWithLeaf, LEN, type KeyTree } from '@quanta/sdk';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';
import { FACTORY, accountAbi, factoryAbi } from './contracts.ts';

export const HEIGHT = 10; // 1024 signatures per key tree
export const ROTATE_BELOW = 64;
const RESTORE_MARGIN = 32; // leaves skipped after a restore, see SECURITY.md
const MAX_EPOCH_SEARCH = 4096;
const PBKDF2_ITERATIONS = 600_000;
const STORE = 'quanta.wallet.v1';
const LEAF = 'quanta.leaf.v1';
const ACTIVITY = 'quanta.activity.v1';
const RELAYER_URL = import.meta.env.VITE_RELAYER_URL || '/api/relay';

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
  vault: { salt: string; iv: string; ct: string };
}

export interface Activity {
  kind: 'send' | 'rotate';
  userOpHash: Hex;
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

export const hasWallet = () => load() !== null;
export const newMnemonic = () => generateMnemonic(wordlist, 256);
export const isValidMnemonic = (m: string) => validateMnemonic(normalize(m), wordlist);
const normalize = (m: string) => m.trim().toLowerCase().split(/\s+/).join(' ');

// ---------- vault ----------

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

async function seal(master: Uint8Array, password: string) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await vaultKey(password, salt), new Uint8Array(master)));
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

async function open(vault: Stored['vault'], password: string) {
  try {
    const key = await vaultKey(password, unb64(vault.salt));
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.ct)));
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
    w.postMessage({ master: master.slice(), epoch, height: HEIGHT });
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
  pkSeed?: Hex;
  nextLeaf: number;
}

async function chainState(address: Address): Promise<ChainState> {
  const code = await publicClient.getCode({ address });
  if (!code || code === '0x') return { deployed: false, nextLeaf: 0 };
  const read = <T>(functionName: 'pkSeed' | 'nextLeaf') =>
    publicClient.readContract({ address, abi: accountAbi, functionName }) as Promise<T>;
  const [pkSeed, nextLeaf] = await Promise.all([read<Hex>('pkSeed'), read<number>('nextLeaf')]);
  return { deployed: true, pkSeed, nextLeaf };
}

type LeafState = { epoch: number; next: number };
const readLeaf = (): LeafState => JSON.parse(localStorage.getItem(LEAF) || '{"epoch":0,"next":0}');
const writeLeaf = (s: LeafState) => localStorage.setItem(LEAF, JSON.stringify(s));

export function remaining(session: Session) {
  const l = readLeaf();
  return l.epoch === session.epoch ? (1 << HEIGHT) - l.next : 1 << HEIGHT;
}

// ---------- lifecycle ----------

export async function createWallet(mnemonic: string, password: string, restore: boolean): Promise<Session> {
  const master = mnemonicToEntropy(normalize(mnemonic), wordlist);
  const leaves0 = await keygen(master, 0);
  const tree0 = loadKeyTree(master, 0, HEIGHT, leaves0);
  const address = predictAddress(bytesToHex(tree0.root), bytesToHex(tree0.pkSeed));

  let epoch = 0;
  let leaves = leaves0;
  let next = 0;
  if (restore) {
    const state = await chainState(address);
    if (state.deployed) {
      epoch = findEpoch(master, state.pkSeed!);
      if (epoch !== 0) leaves = await keygen(master, epoch);
    }
    // Operations signed on the old device may still be floating around.
    next = state.nextLeaf + RESTORE_MARGIN;
  }

  save({
    v: 1,
    address,
    initialRoot: bytesToHex(tree0.root),
    initialPkSeed: bytesToHex(tree0.pkSeed),
    epoch,
    leaves: b64(leaves),
    vault: await seal(master, password),
  });
  writeLeaf({ epoch, next });
  localStorage.setItem(ACTIVITY, '[]');
  return { address, epoch, tree: loadKeyTree(master, epoch, HEIGHT, leaves), master };
}

function findEpoch(master: Uint8Array, onchainSeed: Hex) {
  for (let e = 0; e < MAX_EPOCH_SEARCH; e++) if (bytesToHex(publicSeed(master, e)) === onchainSeed) return e;
  throw new Error('This recovery phrase does not control this account');
}

export async function unlock(password: string): Promise<Session> {
  const s = load();
  if (!s) throw new Error('No wallet');
  const master = await open(s.vault, password);
  return { address: s.address, epoch: s.epoch, tree: loadKeyTree(master, s.epoch, HEIGHT, unb64(s.leaves)), master };
}

/**
 * Reconcile local state with the chain: follow a rotation that landed after
 * the app closed, and never sign below the on chain leaf floor.
 */
export async function sync(session: Session): Promise<Session> {
  const state = await chainState(session.address);
  if (!state.deployed) return session;
  if (state.pkSeed !== bytesToHex(session.tree.pkSeed)) {
    const epoch = findEpoch(session.master, state.pkSeed!);
    const leaves = await keygen(session.master, epoch);
    const s = load()!;
    save({ ...s, epoch, leaves: b64(leaves) });
    writeLeaf({ epoch, next: state.nextLeaf });
    session = { ...session, epoch, tree: loadKeyTree(session.master, epoch, HEIGHT, leaves) };
  }
  const l = readLeaf();
  if (l.epoch === session.epoch && l.next < state.nextLeaf) writeLeaf({ epoch: l.epoch, next: state.nextLeaf });
  return session;
}

export function lock(session: Session) {
  session.master.fill(0);
  session.tree.skSeed.fill(0);
}

export function wipe() {
  [STORE, LEAF, ACTIVITY].forEach((k) => localStorage.removeItem(k));
}

// ---------- account ----------

async function toQuantaAccount(session: Session): Promise<SmartAccount> {
  const s = load()!;
  return toSmartAccount({
    client: publicClient,
    entryPoint: { abi: entryPoint07Abi, address: entryPoint07Address, version: '0.7' },
    async getAddress() {
      return session.address;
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
      // Right size, wrong content: only used for gas estimation.
      const zero = new Uint8Array(32);
      return bytesToHex(encodeSignature({ leaf: 0, ots: Array(LEN).fill(zero), path: Array(HEIGHT).fill(zero) }));
    },
    async signUserOperation(params) {
      const { chainId = apeChain.id, ...op } = params;
      const hash = getUserOperationHash({
        chainId,
        entryPointAddress: entryPoint07Address,
        entryPointVersion: '0.7',
        userOperation: { ...op, sender: session.address },
      });
      return navigator.locks.request('quanta-signer', async () => {
        const l = readLeaf();
        if (l.epoch !== session.epoch) throw new Error('Wallet changed in another tab. Reload to continue.');
        if (l.next >= 1 << HEIGHT) throw new Error('Key tree exhausted');
        writeLeaf({ epoch: l.epoch, next: l.next + 1 }); // reserve before signing
        return bytesToHex(encodeSignature(signWithLeaf(session.tree, l.next, hexToBytes(hash))));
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
  const list = activity().filter((x) => x.userOpHash !== a.userOpHash);
  localStorage.setItem(ACTIVITY, JSON.stringify([a, ...list].slice(0, 100)));
}

function friendly(e: unknown): Error {
  const text = String((e as { details?: string }).details || (e as Error).message || e);
  if (text.includes('AA21')) return new Error('Not enough APE to cover the network fee.');
  if (text.includes('already pending')) return new Error('Wait for your previous transaction to confirm.');
  return e instanceof Error ? e : new Error(text);
}

async function submit(session: Session, calls: { to: Address; value?: bigint; data?: Hex }[], entry: Omit<Activity, 'userOpHash' | 'time' | 'status'>) {
  const account = await toQuantaAccount(session);
  const userOpHash = await bundler.sendUserOperation({ account, calls }).catch((e) => {
    throw friendly(e);
  });
  const a: Activity = { ...entry, userOpHash, time: Date.now(), status: 'pending' };
  record(a);
  const r = await bundler.waitForUserOperationReceipt({ hash: userOpHash, timeout: 120_000 });
  record({ ...a, status: r.success ? 'success' : 'failed', txHash: r.receipt.transactionHash });
  if (!r.success) throw new Error('Transaction reverted');
  return r.receipt.transactionHash;
}

export function send(session: Session, to: Address, value: bigint) {
  return submit(session, [{ to, value }], { kind: 'send', to, value: value.toString() });
}

/** Move to the next key tree. Signed by the current tree, so do it before it runs out. */
export async function rotate(session: Session): Promise<Session> {
  const epoch = session.epoch + 1;
  const leaves = await keygen(session.master, epoch);
  const tree = loadKeyTree(session.master, epoch, HEIGHT, leaves);
  await submit(
    session,
    [
      {
        to: session.address,
        data: encodeFunctionData({
          abi: accountAbi,
          functionName: 'rotateKey',
          args: [bytesToHex(tree.root), bytesToHex(tree.pkSeed), HEIGHT],
        }),
      },
    ],
    { kind: 'rotate' },
  );
  save({ ...load()!, epoch, leaves: b64(leaves) });
  writeLeaf({ epoch, next: 0 });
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
