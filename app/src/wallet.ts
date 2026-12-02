// Wallet core: storage, vaults, key trees, devices and the ERC 4337 account.
//
// Model (see SECURITY.md):
//  * The account has one key tree per signer slot, each with its own on chain
//    leaf counter. Slot 0 is the recovery key, derived from the 24 word
//    phrase. Every device has its own random secret and its own slot.
//  * The phrase is only held (encrypted) until the chain shows the setup
//    operation landed. After that it is wiped, and the paper is the only copy.
//  * Leaf counters live in IndexedDB keyed by account and public seed. Every
//    write is max(stored, new), under one Web Lock, committed with strict
//    durability before the signature exists. A device's secret and counters
//    live in the same database, so storage loss loses the device, it never
//    reuses a key.
//  * Vaults are bound to the account address and the recovery key. Addresses,
//    operation hashes and receipts are computed or checked locally. Relayer
//    gas suggestions are capped before anything is signed.
import {
  bytesToHex,
  concat,
  createPublicClient,
  createWalletClient,
  custom,
  type EIP1193Provider,
  encodeAbiParameters,
  encodeFunctionData,
  formatEther,
  getAddress,
  isAddress,
  hexToBytes,
  http,
  parseEventLogs,
  parseAbiParameters,
  toFunctionSelector,
  type Address,
  type Hex,
} from 'viem';
import { CHAINS, RECOVERY_PART, SHARED_RECOVERY_DOMAIN, netById, type Net } from './chains.ts';
import {
  createBundlerClient,
  entryPoint07Abi,
  entryPoint07Address,
  formatUserOperationRequest,
  getUserOperationHash,
  toPackedUserOperation,
  toSmartAccount,
  type SmartAccount,
  type UserOperation,
} from 'viem/account-abstraction';
import { generateMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { encodeSignature, loadKeyTree, publicSeed, signWithLeaf, LEN, type KeyId, type KeyTree } from '@quanta/sdk';
import { FACTORY, PAYMASTER, PAYMASTER_INTERVAL_S, PAYMASTER_MAX_FEE, RESCUE, accountAbi, accountAddress, factoryAbi, paymasterAbi, rescueAbi } from './contracts.ts';
import { confirmCode, fingerprint, keyMac, linkCode, mailboxId, newNonce, newSecret, normalizeCode, parseLinkCode, type DeviceKey } from './pairing.ts';

export const HEIGHT = 10; // 1024 signatures per device key tree
/** The recovery tree is taller so restores have more leaves to pick from. */
export const RECOVERY_HEIGHT = 12;
export const ROTATE_BELOW = 64;
/** Leaves at the end of every device tree that only a rotation may use. */
export const RESERVE = 4;
export const MAX_SLOTS = 16;
const SEND_LIMIT = (1 << HEIGHT) - RESERVE;
// A restore signs with the recovery tree at a uniformly random leaf above
// nextLeaf + margin. The margin covers operations still in flight from
// before; the randomness makes two uncoordinated restores pick different
// leaves (about 1 in 340 for a pair within the 1,024 leaf window, two signatures each;
// about 1 in 85 within the 256 leaf window the shared first recovery key gets per chain).
// The last step of a restore rotates the recovery key away.
const RESTORE_MARGIN = 32;
// A restore picks its first leaf from a window of this size above the
// counter, so an abandoned restore wastes at most about this much of the tree,
// and the last RECOVERY_RESERVE leaves are kept so a restore that has removed
// every device can always finish rotating the recovery key.
const RESTORE_WINDOW = 1024;
/** Restores of never activated accounts start here; creating never signs this high. */
const UNDEPLOYED_RESTORE_BASE = 2048;
/** Activation attempts a device may sign, well below RESTORE_MARGIN. */
const CREATE_LIMIT = 16;
const RECOVERY_RESERVE = 256;
// resetDevices deletes up to 15 keys; the reset is signed with a call gas limit
// that covers that worst case, so filling slots first can not make it run out.
const RESET_CALL_GAS = 500_000n;
const RESTORE_CALL_GAS = 800_000n;
const DEVICE_CALL_GAS_CAP = 600_000n;
// Leaves a counter is raised by after the app did not shut down cleanly, in
// case the browser lost the last counter write after a signature went out.
const UNCLEAN_MARGIN = 8;
const MAX_OFFERS = 4;
const MAX_EPOCH_SEARCH = 4096;
const PBKDF2_ITERATIONS = 600_000;
const API = import.meta.env.VITE_API_BASE || '';
/**
 * The network this page runs on, fixed for the page's lifetime: switching
 * chains reloads, so no flow in flight can ever mix two chains' state.
 */
export const NET: Net = (() => {
  try {
    return netById(Number(localStorage.getItem('quanta:chain'))) ?? CHAINS[0];
  } catch {
    return CHAINS[0];
  }
})();
export function switchChain(id: number) {
  if (!netById(id)) return;
  localStorage.setItem('quanta:chain', String(id));
  location.reload();
}
const LOOKBACK = NET.lookback;
/** This chain's share of the shared first recovery key: [PART0, PART0 + RECOVERY_PART). */
const PART0 = NET.part * RECOVERY_PART;
const PENDING_HOLD_MS = 3 * 60_000;

// Ceilings on what the relayer may ask for. Our own relayer stays well below
// these; anything above is treated as an attempt to drain the account in fees.
const MAX_PVG = 250_000n;
const MAX_VGL_DEPLOYED = 400_000n;
const MAX_VGL_WITH_DEPLOY = 2_600_000n;
const MAX_CGL = 3_000_000n;
// Far above this chain's normal base fee; anything higher is a lying RPC.
const MAX_FEE_PER_GAS = NET.maxFeePerGas;

const EXECUTE = toFunctionSelector(
  'executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)',
);
const CALLS = parseAbiParameters('(address target, uint256 value, bytes data)[]');

export const publicClient = createPublicClient({ chain: NET.viem, transport: http(NET.rpc) });
/** An independent provider, consulted before anything irreversible (wiping the phrase). */
const crossCheck = createPublicClient({ chain: NET.viem, transport: http(NET.cross) });
const bundler = createBundlerClient({
  client: publicClient,
  transport: http(`${API}/api/relay/${NET.id}`, { fetchOptions: { headers: { 'x-quanta': '1' } } }),
  userOperation: {
    // ApeChain's base fee barely moves and priority fees are ignored, so the
    // default 2x headroom only inflates the prefund the account must hold.
    // Both providers: a lying one must not inflate what we ask the user to send.
    async estimateFeesPerGas() {
      const [a, b] = (await Promise.all([publicClient.getBlock(), crossCheck.getBlock()])).map((x) => x.baseFeePerGas ?? 0n);
      const [lo, hi] = a < b ? [a, b] : [b, a];
      if (hi > (lo * 3n) / 2n + NET.feeSlack) throw new WalletError('The two network providers disagree about fees. Try again shortly.');
      // Bid from the higher one: the tolerance caps any overbid, and a low
      // liar can not leave a signed operation that never gets included.
      return { maxFeePerGas: (hi * 5n) / 4n, maxPriorityFeePerGas: 0n };
    },
  },
});

type Sealed = { salt: string; iv: string; ct: string };
type Call = { to: Address; value?: bigint; data?: Hex };

interface Setup {
  /** The 24 word entropy, sealed. Wiped once the chain shows setup landed. */
  vault: Sealed;
  /** Recovery tree that signs the setup operation. */
  epoch: number;
  leaves: string;
  /** First leaf the setup operations sign with. */
  leaf: number;
  /** Slot 0's on chain nextLeaf when this setup began, to spot a concurrent restore. */
  chainNext: number;
  /** Restore: remove every device, then rotate the recovery key and add this device. */
  restore: boolean;
  /** Public seed of the recovery tree that signs, and of the next 32 epochs: lets the
   *  app follow setup without decrypting the phrase. Absent in wallets set up before v5.12. */
  pkSeed?: Hex;
  next?: Hex[];
}

interface Stored {
  v: 4;
  address: Address;
  /** Slot this device signs from, 0 until setup assigns one. */
  slot: number;
  epoch: number;
  leaves: string; // base64, public data
  /** Epoch 0 recovery key, which the address commits to. */
  recovery: DeviceKey;
  vault: Sealed; // this device's secret
  setup?: Setup;
  /** Made before multi chain: its first recovery key is ApeChain's own, and the wallet lives only there. */
  legacy?: boolean;
}

export interface Activity {
  kind: 'send' | 'rotate' | 'setup' | 'link' | 'remove';
  userOpHash: Hex;
  nonce?: string;
  to?: Address;
  value?: string;
  time: number;
  /** unknown: its nonce was used but no event was found. refused: the relayer said it would not send it. */
  status: 'pending' | 'success' | 'failed' | 'unknown' | 'refused';
  txHash?: Hex;
  /** Landed after the wallet had said it was not sent; blocks sending until shown once. */
  surprise?: boolean;
  /** The user was already told about this record. */
  shown?: boolean;
  /** The user was told it may have been sent: if it lands, block sending until that is shown. */
  told?: boolean;
}

export interface Session {
  address: Address;
  slot: number;
  epoch: number;
  tree: KeyTree;
  secret: Uint8Array;
  recovery: DeviceKey;
  /** Ciphertext of this device's vault: identifies the stored wallet across tabs. */
  vaultId: string;
  /** See Stored.legacy. */
  legacy?: boolean;
  /** The phrase and its tree are only decrypted inside finishSetup, never at unlock. */
  setup?: { master?: Uint8Array; tree?: KeyTree; epoch: number; leaf: number; restore: boolean; chainNext: number; pkSeed: Hex; next: Hex[] };
}

export interface Device {
  slot: number;
  root: Hex;
  pkSeed: Hex;
  nextLeaf: number;
  /** Unix seconds before which the key can not sign (a newly linked device). */
  activeAfter: number;
}

function b64(b: Uint8Array) {
  let s = '';
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return btoa(s);
}
const unb64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
/** Errors the wallet writes itself. Only these are ever shown: text from providers, the relayer or another wallet never is. */
export class WalletError extends Error {}

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const normalize = (m: string) => m.trim().toLowerCase().split(/\s+/).join(' ');
/**
 * Key trees are bound to this chain, this factory and their height, see sdk
 * KeyId. One exception: the first recovery key fixes the account address, so
 * it is the same on every chain, and each chain signs only in its own share
 * of its leaves (PART0). Every later recovery key is bound to one chain again.
 */
const isShared = (epoch: number, height: number) => epoch === 0 && height === RECOVERY_HEIGHT;
// Legacy: wallets made before multi chain derived the first recovery key
// under ApeChain's id like every other key. They exist only on ApeChain, so
// that key never signs anywhere else and keeps its whole tree.
const keyId = (epoch: number, height = HEIGHT, legacy = false): KeyId => ({
  chainId: isShared(epoch, height) && !legacy ? SHARED_RECOVERY_DOMAIN : NET.id,
  factory: FACTORY,
  epoch,
  height,
});
/** Does this recovery epoch sign inside this chain's share of the shared key? */
const inShare = (epoch: number, legacy = false) => epoch === 0 && !legacy;
/** Leaf offset for signing with a recovery tree of this epoch on this chain. */
const recBase = (epoch: number, legacy = false) => (inShare(epoch, legacy) ? PART0 : 0);
const pub = (t: KeyTree): DeviceKey => ({ root: bytesToHex(t.root), pkSeed: bytesToHex(t.pkSeed), height: t.height });
const randomBelow = (n: number) => crypto.getRandomValues(new Uint32Array(1))[0] % n;
// The custom header makes any cross site request need a preflight, which the API refuses.
const json = { 'content-type': 'application/json', 'x-quanta': '1' };

export const newMnemonic = () => generateMnemonic(wordlist, 256);
export const isValidMnemonic = (m: string) => validateMnemonic(normalize(m), wordlist);

// ---------- storage ----------
//
// One IndexedDB database for everything, with the same code in a web page, an
// installed web app and the extension (each origin has its own database). Transactions are serialised by the browser
// process across tabs, and strict durability commits to disk before resolving.

let db: Promise<IDBDatabase> | undefined;
function idb() {
  return (db ??= new Promise((resolve, reject) => {
    const req = indexedDB.open('quanta', 3);
    req.onupgradeneeded = () => {
      for (const s of ['floor', 'kv']) if (!req.result.objectStoreNames.contains(s)) req.result.createObjectStore(s);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
    req.onblocked = () => reject(new WalletError('Close other Quanta tabs and reload.'));
  }));
}

async function tx<T>(store: 'floor' | 'kv', mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const t = (await idb()).transaction(store, mode, { durability: 'strict' });
  const req = fn(t.objectStore(store));
  return new Promise((resolve, reject) => {
    t.oncomplete = () => resolve(req.result);
    t.onerror = t.onabort = () => reject(t.error ?? new WalletError('Storage failed'));
  });
}

const kvGet = <T>(k: string) => tx('kv', 'readonly', (s) => s.get(k)) as Promise<T | undefined>;
const kvSet = (k: string, v: unknown) => tx('kv', 'readwrite', (s) => s.put(v, k));
const WALLET = `wallet:${NET.id}`;
const ACTIVITY = `activity:${NET.id}`;
/**
 * Wallets from before multi chain were ApeChain only and stored without a
 * chain id. Move the wallet, its activity and every counter together, in one
 * transaction: a wallet moved without its counters could reuse keys. Under
 * the signer lock, which older versions take too, and the old counters are
 * copied, not deleted, so a tab still running an older version keeps them.
 */
let migrated: Promise<void> | undefined;
function migrate() {
  return (migrated ??= (async () => {
    if (NET.id !== CHAINS[0].id) return;
    const d = await idb();
    // The lock taken directly: withSigner waits for this migration first.
    await navigator.locks.request(SIGNER_LOCK, () => new Promise<void>((resolve, reject) => {
      const t = d.transaction(['kv', 'floor'], 'readwrite', { durability: 'strict' });
      const kv = t.objectStore('kv');
      const floor = t.objectStore('floor');
      const old = kv.get('wallet');
      old.onsuccess = () => {
        if (old.result === undefined) return;
        const fresh = kv.get(WALLET);
        fresh.onsuccess = () => {
          if (fresh.result !== undefined) return; // never overwrite a wallet already moved or made here
          kv.put({ ...(old.result as Stored), legacy: true }, WALLET);
          kv.delete('wallet');
          const acts = kv.get('activity');
          acts.onsuccess = () => {
            if (acts.result !== undefined) kv.put(acts.result, ACTIVITY);
            kv.delete('activity');
          };
          const cur = floor.openCursor();
          cur.onsuccess = () => {
            const c = cur.result;
            if (!c) return;
            const k = String(c.key);
            if (k.startsWith('0x')) {
              const key = `${NET.id}:${k}`;
              const v = c.value as number;
              const prev = floor.get(key);
              prev.onsuccess = () => void floor.put(Math.max(v, (prev.result as number | undefined) ?? 0), key);
            }
            c.continue();
          };
        };
      };
      t.oncomplete = () => resolve();
      t.onerror = t.onabort = () => reject(t.error ?? new WalletError('Storage failed'));
    }));
  })());
}
const load = async () => (await migrate(), kvGet<Stored>(WALLET));

/** Public seeds of the recovery tree at this epoch and the next 32. */
function setupSeeds(master: Uint8Array, epoch: number, legacy = false) {
  const seed = (e: number) => bytesToHex(publicSeed(master, keyId(e, RECOVERY_HEIGHT, legacy)));
  return { pkSeed: seed(epoch), next: Array.from({ length: 32 }, (_, i) => seed(epoch + 1 + i)) };
}
const save = (s: Stored) => kvSet(WALLET, s);

export const hasWallet = async () => (await sweepHandoff(), (await load()) !== undefined);
/** This wallet's address on another chain this browser holds it on, if any: the same phrase gives the same address everywhere. */
export async function walletElsewhere(): Promise<{ address: Address; chain: Net } | null> {
  for (const c of CHAINS) {
    if (c.id === NET.id) continue;
    const w = await kvGet<Stored>(`wallet:${c.id}`);
    // A legacy wallet's address is not this phrase's address anywhere else.
    if (w && !w.legacy) return { address: w.address, chain: c };
  }
  return null;
}

/** Ask the browser not to evict our storage. Resolves to whether it is persistent. */
export async function persistStorage() {
  try {
    return (await navigator.storage?.persisted?.()) || (await navigator.storage?.persist?.()) || false;
  } catch {
    return false;
  }
}

const SIGNER_LOCK = 'quanta-signer';
// Migration first, outside the lock: anything that reads storage under the
// lock then finds it already moved, and never waits on the lock it holds.
const withSigner = <T>(fn: () => Promise<T>) => migrate().then(() => navigator.locks.request(SIGNER_LOCK, fn) as Promise<T>);

/** Read, change and write the stored wallet under the signer lock, only if it is still ours. */
function update(session: Session, change: (s: Stored) => void) {
  return withSigner(async () => {
    const s = await load();
    if (!s || !same(s.address, session.address) || s.vault.ct !== session.vaultId) {
      throw new WalletError('Wallet changed in another tab. Reload to continue.');
    }
    change(s);
    await save(s);
  });
}

// ---------- leaf counters ----------

// Per chain: the shared first recovery key has the same seed everywhere, and
// each chain counts only its own share of it.
const floorKey = (address: Address, pkSeed: Hex) => `${NET.id}:${address.toLowerCase()}:${pkSeed.toLowerCase()}`;

async function getFloor(address: Address, pkSeed: Hex): Promise<number> {
  await migrate();
  return ((await tx('floor', 'readonly', (s) => s.get(floorKey(address, pkSeed)))) as number | undefined) ?? 0;
}

/** Only ever raises. Callers must hold the signer lock. */
async function raiseFloor(address: Address, pkSeed: Hex, next: number) {
  if (next > (await getFloor(address, pkSeed))) await tx('floor', 'readwrite', (s) => s.put(next, floorKey(address, pkSeed)));
}

export async function remaining(session: Session) {
  return Math.max(0, (1 << HEIGHT) - (await getFloor(session.address, bytesToHex(session.tree.pkSeed))));
}

// ---------- vaults ----------

const bindingOf = (s: Pick<Stored, 'address' | 'recovery'>, label: string) =>
  new TextEncoder().encode(`quanta.v4|${label}|${s.address.toLowerCase()}|${s.recovery.root}|${s.recovery.pkSeed}`);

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
  const copy = new Uint8Array(secret);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, copy).finally(() => copy.fill(0));
  return { salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
}

async function open(v: Sealed, password: string, aad: Uint8Array<ArrayBuffer>) {
  try {
    const key = await vaultKey(password, unb64(v.salt));
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.iv), additionalData: aad }, key, unb64(v.ct)));
  } catch {
    throw new WalletError('Wrong password');
  }
}

/** Re-check the password before sensitive actions (linking or removing devices). */
export async function verifyPassword(session: Session, password: string) {
  const s = await load();
  if (!s || s.vault.ct !== session.vaultId) throw new WalletError('Wallet changed in another tab. Reload to continue.');
  (await open(s.vault, password, bindingOf(s, 'device'))).fill(0);
}

// ---------- keys ----------

/** Derive one key tree's leaves in parallel, one worker per core. */
async function keygen(secret: Uint8Array, id: KeyId): Promise<Uint8Array> {
  const count = 1 << id.height;
  const workers = Math.max(1, Math.min(navigator.hardwareConcurrency || 4, 8));
  const per = Math.ceil(count / workers);
  const parts = await Promise.all(
    Array.from({ length: workers }, (_, i) => {
      const from = i * per;
      const to = Math.min(count, from + per);
      if (from >= to) return Promise.resolve(new Uint8Array(0));
      return new Promise<Uint8Array>((resolve, reject) => {
        const w = new Worker(new URL('./keygen.worker.ts', import.meta.url), { type: 'module' });
        w.onmessage = (e) => (resolve(e.data), w.terminate());
        w.onerror = () => (reject(new WalletError('Key generation failed in this browser. Reload and try again.')), w.terminate());
        const copy = secret.slice();
        w.postMessage({ master: copy, id, from, to }, [copy.buffer]); // transferred, not left behind
      });
    }),
  );
  const out = new Uint8Array(count * 32);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

async function tree(secret: Uint8Array, epoch: number, height = HEIGHT, legacy = false) {
  const id = keyId(epoch, height, legacy);
  const leaves = await keygen(secret, id);
  // Leaves come from our own workers running the same code; spot checks catch a
  // broken worker, the chain root check in sync catches anything else.
  return { leaves, tree: loadKeyTree(secret, id, leaves, 4) };
}

/** A fresh device: random secret and its first key tree. */
export async function newDevice() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  return { secret, ...(await tree(secret, 0)) };
}
export type NewDevice = Awaited<ReturnType<typeof newDevice>>;

function findEpoch(secret: Uint8Array, onchainSeed: Hex, height: number, legacy = false) {
  for (let e = 0; e < MAX_EPOCH_SEARCH; e++) if (same(bytesToHex(publicSeed(secret, keyId(e, height, legacy))), onchainSeed)) return e;
  return -1;
}

const deployedOn = async (client: typeof publicClient, address: Address) => {
  const code = await client.getCode({ address });
  return !!code && code !== '0x';
};
const isDeployed = (address: Address) => deployedOn(publicClient, address);

/** Deployment as both providers see it; refuses if they disagree. */
async function deployedAgreed(address: Address) {
  const [a, b] = await Promise.all([deployedOn(publicClient, address), deployedOn(crossCheck, address)]);
  if (a !== b) throw new WalletError('The two network providers disagree about this account. Try again later.');
  return a;
}

/** Device slots (1 to 15) in use, as both providers see them. */
async function devicesAgreed(address: Address) {
  if (!(await deployedAgreed(address))) return [];
  const seen = await Promise.all(
    [publicClient, crossCheck].map((c) =>
      Promise.all(Array.from({ length: MAX_SLOTS - 1 }, (_, i) => readKey(address, i + 1, c))).then((ks) =>
        // A slot counts while it can still sign, as QuantaPaymaster counts it;
        // a used up slot can not act, and the second step resets it anyway.
        ks.map((k, i) => (BigInt(k[0]) !== 0n && Number(k[2]) < 1 << Number(k[3]) ? i + 1 : 0)).filter(Boolean),
      ),
    ),
  );
  return [...new Set([...seen[0], ...seen[1]])];
}

const readKey = (address: Address, slot: number, client = publicClient) =>
  client.readContract({ address, abi: accountAbi, functionName: 'keys', args: [BigInt(slot)] });

/**
 * Every key either provider reports. The new device warning is the main
 * defence during the 24 hour delay, so one lying provider must not hide one.
 */
export async function devices(address: Address): Promise<Device[]> {
  const read = async (client: typeof publicClient) => {
    if (!(await deployedOn(client, address))) return [];
    const all = await Promise.all(Array.from({ length: MAX_SLOTS }, (_, slot) => readKey(address, slot, client)));
    return all
      .map(([root, pkSeed, nextLeaf, , activeAfter], slot) => ({ slot, root, pkSeed, nextLeaf, activeAfter }))
      .filter((d) => BigInt(d.root) !== 0n);
  };
  // Fail closed: without the second provider a lying primary could hide a device.
  const [a, b] = await Promise.all([read(publicClient), read(crossCheck)]);
  // Same key on both: keep the later activation, so a lying provider can not
  // make a waiting device look active and hide the warning.
  const merged = a.map((d) => {
    const o = b.find((x) => x.slot === d.slot && same(x.root, d.root));
    return o && o.activeAfter > d.activeAfter ? { ...d, activeAfter: o.activeAfter } : d;
  });
  return [...merged, ...b.filter((d) => !a.some((x) => x.slot === d.slot && same(x.root, d.root)))].sort((x, y) => x.slot - y.slot);
}

/** A random free device slot, or null. Random so concurrent links rarely collide. */
async function freeSlot(address: Address) {
  const used = new Set((await devices(address)).map((d) => d.slot));
  const free = Array.from({ length: MAX_SLOTS - 1 }, (_, i) => i + 1).filter((s) => !used.has(s));
  return free.length ? free[randomBelow(free.length)] : null;
}

const accountNonce = (address: Address, slot: number) =>
  publicClient.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [address, BigInt(slot)] });

// ---------- create and restore ----------

/** Identifies the stored wallet (or null). Flows capture it at the start and refuse to overwrite anything else. */
export const walletId = async () => (await load())?.vault.ct ?? null;

/** Save a new wallet only if the stored one is still the one the flow started with. */
function replaceWallet(expected: string | null, gen: number, write: () => Promise<void>) {
  return withSigner(async () => {
    // Locked while this flow ran: write nothing, so a "locked" answer never hides a replaced wallet.
    if (locks !== gen) throw locked();
    if (((await load())?.vault.ct ?? null) !== expected) throw new WalletError('Another tab changed this wallet. Reload and start again.');
    await write();
  });
}

/** New wallet: recovery key from the phrase, a fresh key for this device. */
export function createWallet(mnemonic: string, password: string, expected: string | null) {
  return setUp(mnemonic, password, false, expected);
}

/** Restore from the phrase onto this device: removes every other device and rotates the recovery key. */
export function restoreWallet(mnemonic: string, password: string, expected: string | null, allowNew = false) {
  return setUp(mnemonic, password, true, expected, allowNew);
}

async function setUp(mnemonic: string, password: string, restore: boolean, expected: string | null, allowNew = false): Promise<Session> {
  return setUpMaster(mnemonicToEntropy(normalize(mnemonic), wordlist), password, restore, expected, allowNew);
}

// ---------- adding the wallet on another chain ----------
//
// The phrase is needed once per chain (only the recovery key can register a
// device there). So it is not typed again, setup keeps it sealed with the
// password, chain independent, until the wallet is on every supported chain
// or for a week, whichever is first. That is the same exposure as a setup
// waiting for its first activation: someone holding this device and the
// password could open it.
const HANDOFF = 'handoff';
const HANDOFF_MS = 7 * 24 * 60 * 60_000;
type Handoff = { address: Address; vault: Sealed; expires: number };
const handoffAad = (address: Address) => new TextEncoder().encode(`quanta.v4|handoff|${address.toLowerCase()}`);

async function liveHandoff(): Promise<Handoff | null> {
  const h = await kvGet<Handoff>(HANDOFF);
  if (!h) return null;
  if (h.expires < Date.now()) return (await tx('kv', 'readwrite', (st) => st.delete(HANDOFF)), null);
  return h;
}

/**
 * Drop the sealed phrase once it has expired, once no wallet here has its
 * address any more, or once its wallet is on every supported chain. Runs at
 * load, unlock, link and setup, so the week is kept without visiting Welcome.
 */
function sweepHandoff() {
  return withSigner(async () => {
    const h = await kvGet<Handoff>(HANDOFF);
    if (!h) return;
    const held = await Promise.all(CHAINS.map((c) => kvGet<Stored>(`wallet:${c.id}`)));
    const ours = held.filter((w) => w && same(w.address, h.address));
    if (h.expires < Date.now() || ours.length === 0 || ours.length === CHAINS.length) await tx('kv', 'readwrite', (st) => st.delete(HANDOFF));
  });
}

/** Can this wallet be added on this chain with the password alone? */
export async function canAddWithPassword(address: Address) {
  const h = await liveHandoff();
  return !!h && same(h.address, address);
}

/**
 * Add the wallet held on another chain to this one, from the sealed phrase.
 * Only where the account is not deployed yet: there a restore would remove
 * the devices already on this chain, which is what linking is for.
 */
export async function addWithPassword(password: string, expected: string | null, shown: Address) {
  const gen = locks;
  const h = await liveHandoff();
  if (!h || !same(h.address, shown)) throw new WalletError('Enter your recovery phrase to add this wallet here.');
  if (await deployedAgreed(h.address)) {
    throw new WalletError(`This wallet is already in use on ${NET.name}. Link this browser from a device set up there instead.`);
  }
  const master = await open(h.vault, password, handoffAad(h.address));
  if (locks !== gen) throw (master.fill(0), locked());
  // allowNew: the sealed phrase is the one this wallet was made from, so its
  // address needs no "never activated" confirmation; it must still match.
  return setUpMaster(master, password, true, expected, true, h.address, gen);
}

/**
 * A new wallet's pending setup on another chain, built the way setUpFrom
 * builds one here: that chain's own device key and recovery seeds, creating
 * from the start of that chain's share of the shared recovery key. Never
 * replaces a wallet that chain already holds.
 */
async function createOn(c: Net, master: Uint8Array, password: string, rec0: { leaves: Uint8Array; tree: KeyTree }, id: { address: Address; recovery: DeviceKey }, gen: number) {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  try {
    const deviceId: KeyId = { chainId: c.id, factory: FACTORY, epoch: 0, height: HEIGHT };
    const leaves = await keygen(secret, deviceId);
    loadKeyTree(secret, deviceId, leaves, 4).skSeed.fill(0); // same spot check unlock does
    const seed = (e: number) => bytesToHex(publicSeed(master, { chainId: c.id, factory: FACTORY, epoch: e, height: RECOVERY_HEIGHT }));
    const leaf = c.part * RECOVERY_PART;
    const stored: Stored = {
      v: 4,
      ...id,
      slot: 0,
      epoch: 0,
      leaves: b64(leaves),
      vault: await seal(secret, password, bindingOf(id, 'device')),
      setup: {
        vault: await seal(master, password, bindingOf(id, 'setup')),
        epoch: 0,
        leaves: b64(rec0.leaves),
        leaf,
        restore: false,
        chainNext: 0,
        pkSeed: bytesToHex(rec0.tree.pkSeed),
        next: Array.from({ length: 32 }, (_, i) => seed(1 + i)),
      },
    };
    // A lock while sealing wipes the phrase first: store nothing then.
    if (locks !== gen || !master.some((b) => b !== 0)) return;
    const key = `wallet:${c.id}`;
    const floorKeyC = `${c.id}:${id.address.toLowerCase()}:${bytesToHex(rec0.tree.pkSeed).toLowerCase()}`;
    await withSigner(async () => {
      if (locks !== gen || (await kvGet(key)) !== undefined) return;
      // An older version may have written its unmigrated ApeChain wallet since.
      if (c.id === CHAINS[0].id && (await kvGet('wallet')) !== undefined) return;
      const f = ((await tx('floor', 'readonly', (st) => st.get(floorKeyC))) as number | undefined) ?? 0;
      if (leaf > f) await tx('floor', 'readwrite', (st) => st.put(leaf, floorKeyC));
      await kvSet(`activity:${c.id}`, []);
      await kvSet(key, stored);
    });
  } finally {
    secret.fill(0);
  }
}

async function setUpMaster(master: Uint8Array, password: string, restore: boolean, expected: string | null, allowNew = false, mustBe?: Address, since = locks): Promise<Session> {
  const held = new Set<KeyTree>();
  const gen = since;
  try {
    return await setUpFrom(master, password, restore, expected, allowNew, held, gen, mustBe);
  } finally {
    // Also when setup fails, stops to ask the user something, or was locked.
    master.fill(0);
    for (const t of held) t.skSeed.fill(0);
    for (const x of setupSecrets) if (x.master === master) setupSecrets.delete(x);
  }
}

async function setUpFrom(master: Uint8Array, password: string, restore: boolean, expected: string | null, allowNew: boolean, held: Set<KeyTree>, gen: number, mustBe?: Address): Promise<Session> {
  // Registered so a lock wipes the phrase and these trees while setup runs.
  const live = (t: KeyTree) => (held.add(t), setupSecrets.add({ master, tree: t }), t);
  // A lock wipes the phrase mid flow: stop as locked, never as a wrong phrase.
  const alive = () => {
    if (locks !== gen) throw locked();
  };
  let rec0 = await tree(master, 0, RECOVERY_HEIGHT);
  alive();
  live(rec0.tree);
  let recovery = pub(rec0.tree);
  let address = accountAddress(recovery.root, recovery.pkSeed, RECOVERY_HEIGHT);
  let legacy = false;
  // A phrase from before multi chain: its account sits at the address of the
  // ApeChain bound key. Prefer that one whenever it is deployed (anyone can
  // deploy the new address, so it must not win just by existing), and when
  // neither is deployed, the one that holds funds.
  if (restore && NET.id === CHAINS[0].id) {
    const old = await tree(master, 0, RECOVERY_HEIGHT, true);
    alive();
    live(old.tree);
    const oldRecovery = pub(old.tree);
    const oldAddress = accountAddress(oldRecovery.root, oldRecovery.pkSeed, RECOVERY_HEIGHT);
    // Both providers must agree: one alone must not steer which account a restore targets.
    const funded = async (a: Address) => {
      const [x, y] = await Promise.all([publicClient, crossCheck].map((c) => c.getBalance({ address: a })));
      if (x > 0n !== y > 0n) throw new WalletError('The two network providers disagree about this account. Try again later.');
      return x > 0n;
    };
    const useOld =
      (await deployedAgreed(oldAddress)) ||
      (!(await deployedAgreed(address)) && (await funded(oldAddress)) && !(await funded(address)));
    if (useOld) {
      rec0.tree.skSeed.fill(0);
      (rec0 = old), (recovery = oldRecovery), (address = oldAddress), (legacy = true);
    } else old.tree.skSeed.fill(0);
  }

  if (mustBe && !same(mustBe, address)) throw new WalletError('The saved phrase does not match this wallet. Enter your recovery phrase instead.');

  let rec = rec0;
  let recEpoch = 0;
  // Creating signs upward from the start of this chain's share.
  let leaf = PART0;
  let chainNext = 0;
  if (restore) {
    let next = 0;
    const exists = await deployedAgreed(address);
    // Adding with the password only ever sets up a chain the account is not on yet.
    if (exists && mustBe) throw new WalletError(`This wallet is already in use on ${NET.name}. Link this browser from a device set up there instead.`);
    // A mistyped word can still pass the checksum and lead to a different,
    // empty account. Restoring one that was never activated needs a yes.
    // The same address as this wallet on another chain proves the words are right.
    if (!exists && !allowNew && same((await walletElsewhere())?.address ?? '0x', address)) allowNew = true;
    if (!exists && !allowNew) {
      throw Object.assign(
        new WalletError(`No activated account belongs to this phrase. It would restore ${address}. Check every word; if this is a wallet you created and never activated, confirm below.`),
        { noAccount: address },
      );
    }
    if (exists) {
      const [root, pkSeed, nextLeaf] = await readKey(address, 0);
      // A restore picks its leaf from this counter, so both providers must agree on it.
      const [, otherSeed, otherNext] = await readKey(address, 0, crossCheck);
      if (!same(otherSeed, pkSeed) || otherNext !== nextLeaf) throw new WalletError('The two network providers disagree about this account. Try again later.');
      alive();
      recEpoch = findEpoch(master, pkSeed, RECOVERY_HEIGHT, legacy);
      if (recEpoch < 0) throw new WalletError('This recovery phrase does not control this account');
      if (recEpoch !== 0) (rec = await tree(master, recEpoch, RECOVERY_HEIGHT, legacy)), alive(), live(rec.tree);
      if (!same(bytesToHex(rec.tree.root), root)) throw new WalletError('On chain recovery key does not match this phrase');
      next = nextLeaf;
    }
    chainNext = next;
    // A never activated account has no chain counter to start from, and a
    // device that created it signs from leaf 0 upward: take a window of the
    // tree that creating never reaches.
    // The shared first recovery key signs only inside this chain's share.
    const shared = inShare(recEpoch, legacy);
    const base = recBase(recEpoch, legacy);
    const top = shared ? PART0 + RECOVERY_PART : 1 << RECOVERY_HEIGHT;
    const scale = shared ? RECOVERY_PART / (1 << RECOVERY_HEIGHT) : 1;
    if (exists && shared && next !== 0 && (next < base || next > top)) throw new WalletError('This account\'s recovery key was used outside this chain\'s share. Restore is not safe; contact support.');
    const lo = exists ? Math.max(next, base) + RESTORE_MARGIN : base + UNDEPLOYED_RESTORE_BASE * scale;
    // The reserve keeps leaves for a restore that has removed every device; a
    // restore that starts with none left may use it.
    const noDevices = next > 0 && (await devicesAgreed(address)).length === 0;
    const hi = Math.min(lo + RESTORE_WINDOW * scale, top - (noDevices ? 2 : RECOVERY_RESERVE * scale));
    if (hi - lo < 64) throw new WalletError('The recovery key is nearly used up. Restore is not safe; contact support.');
    leaf = lo + randomBelow(hi - lo);
  }
  if (rec !== rec0) rec0.tree.skSeed.fill(0);

  const device = await newDevice();
  const id = { address, recovery };
  // Public seeds, worked out before the phrase is wiped below.
  const seeds = setupSeeds(master, recEpoch, legacy);
  const stored: Stored = {
    v: 4,
    ...id,
    ...(legacy ? { legacy } : {}),
    slot: 0,
    epoch: 0,
    leaves: b64(device.leaves),
    vault: await seal(device.secret, password, bindingOf(id, 'device')),
    setup: { vault: await seal(master, password, bindingOf(id, 'setup')), epoch: recEpoch, leaves: b64(rec.leaves), leaf, restore, chainNext, ...seeds },
  };
  // Everything that can fail is done; only now replace what is stored.
  // A restore after a crash: the recovery counter here may have lost its last write.
  await skipAfterCrash(address, null, [bytesToHex(rec.tree.pkSeed)]);
  const before = (await load())?.address;
  await replaceWallet(expected, gen, async () => {
    await raiseFloor(address, bytesToHex(rec.tree.pkSeed), leaf);
    await save(stored);
  });
  // Same account again: keep its records, which still guard against paying twice.
  if (!before || !same(before, address)) await kvSet(ACTIVITY, []);
  // A brand new wallet can not be in use anywhere yet: set it up on every
  // other chain now, while the phrase is here, so each one only needs
  // funding and activation.
  if (!restore && !legacy) {
    for (const c of CHAINS) {
      if (c.id === NET.id || locks !== gen) continue;
      // Best effort: this chain is already saved, and any other chain can still be added later.
      await createOn(c, master, password, rec0, { address, recovery }, gen).catch(() => {});
    }
  }
  // Keep the phrase sealed for adding this wallet on the other chains, never
  // for a legacy wallet (it lives on ApeChain only), and never extend a
  // handoff that already exists for this address.
  if (!legacy) {
    const h = await kvGet<Handoff>(HANDOFF);
    const everywhere = (await Promise.all(CHAINS.map((c) => kvGet<Stored>(`wallet:${c.id}`)))).every((w) => w && same(w.address, address));
    if (!everywhere && (!h || !same(h.address, address)) && locks === gen) {
      const vault = await seal(master, password, handoffAad(address));
      // A lock while sealing wipes the phrase first: store nothing then.
      if (locks === gen) await kvSet(HANDOFF, { address, vault, expires: Date.now() + HANDOFF_MS } satisfies Handoff);
    }
  }
  await sweepHandoff();
  // Sealed and stored: the plain phrase and the recovery tree's secret go now.
  master.fill(0);
  rec.tree.skSeed.fill(0);
  for (const x of setupSecrets) if (x.master === master) setupSecrets.delete(x);
  if (locks !== gen) throw (device.secret.fill(0), device.tree.skSeed.fill(0), savedButLocked());
  startHeartbeat();
  return {
    address,
    slot: 0,
    epoch: 0,
    tree: device.tree,
    secret: device.secret,
    recovery,
    vaultId: stored.vault.ct,
    legacy,
    setup: { epoch: recEpoch, leaf, restore, chainNext, ...seeds },
  };
}

// ---------- linking ----------

/** New device side: publish the public key and get the code to show. */
export async function requestLink(device: NewDevice) {
  const key = pub(device.tree);
  const secret = newSecret();
  const id = mailboxId(secret);
  const mac = keyMac(secret, NET.id, key);
  const res = await fetch(`${API}/api/pair`, { method: 'POST', headers: json, body: JSON.stringify({ id, key, mac }) });
  const body = (await res.json().catch(() => ({}))) as { id?: string; error?: string };
  if (res.status === 429 || res.status === 503) throw new WalletError('The link server is busy. Wait a few minutes and try again.');
  if (!res.ok || body.id !== id) throw new WalletError('The link server returned an unexpected answer. Try again.');
  // The secret is shown to the user and never sent anywhere.
  return { code: linkCode(secret), id, secret };
}

export interface LinkOffer {
  address: Address;
  slot: number;
  recovery: DeviceKey;
  nonce: Hex;
  /** The approving wallet is a legacy one (only affects what the app says, never a key). */
  legacy?: boolean;
}

/**
 * New device side: offers posted for our mailbox so far (untrusted, at most
 * four). Throws if the mailbox no longer holds our own key: then someone has
 * swapped it, and whoever approves the code would be approving them.
 */
export async function pollLink(id: string, device: NewDevice, secret: string): Promise<LinkOffer[]> {
  const res = await fetch(`${API}/api/pair/${id}`, { headers: { 'x-quanta': '1' } });
  if (!res.ok) return [];
  const body = (await res.json().catch(() => ({}))) as { key?: DeviceKey; mac?: Hex; offers?: unknown };
  const key = pub(device.tree);
  if (!body.key || !same(body.key.root, key.root) || !same(body.key.pkSeed, key.pkSeed) || !body.mac || !same(body.mac, keyMac(secret, NET.id, key))) {
    throw new WalletError('The link server no longer holds this device\'s key. Do not approve this code; if you already did, remove that device on your other device now.');
  }
  return Array.isArray(body.offers) ? (body.offers.slice(0, MAX_OFFERS) as LinkOffer[]) : [];
}

/**
 * New device side: find the offer whose confirm code matches what the user
 * typed. Exactly one may match; if more than one does, or a matching offer
 * fails its checks, nothing is accepted. Then check that the address follows
 * from the recovery key and the chain holds our key in that slot.
 */
export async function checkLink(device: NewDevice, secret: string, offers: LinkOffer[], typedConfirm: string): Promise<LinkOffer> {
  const key = pub(device.tree);
  const typed = normalizeCode(typedConfirm);
  const h = (v: unknown, n: number) => typeof v === 'string' && new RegExp(`^0x[0-9a-fA-F]{${n * 2}}$`).test(v);
  // Copies that differ only in letter case are the same approval, not a second one.
  const seen = new Set<string>();
  const unique = offers.slice(0, MAX_OFFERS).filter((o) => {
    if (!o?.recovery || !h(o.address, 20) || !h(o.nonce, 8) || !h(o.recovery.root, 32) || !h(o.recovery.pkSeed, 32)) return false;
    if (!Number.isInteger(o.slot) || o.slot < 1 || o.slot > 15 || o.recovery.height !== RECOVERY_HEIGHT) return false;
    const id = [o.address, o.slot, o.nonce, o.recovery.root, o.recovery.pkSeed, o.recovery.height].join(':').toLowerCase();
    return !seen.has(id) && !!seen.add(id);
  });
  const matching = unique.filter((o) => {
    try {
      return confirmCode(secret, o.nonce, o.address, o.slot, key, o.recovery) === typed;
    } catch {
      return false;
    }
  });
  if (matching.length === 0) {
    throw new WalletError('That code does not match. Check it on your other device. If it keeps failing, remove the device you just approved there and start again.');
  }
  if (matching.length > 1) throw new WalletError('More than one approval matched. Someone may have seen your code: start again with a new one.');
  const offer = { ...matching[0], address: getAddress(matching[0].address) };
  if (offer.recovery.height !== RECOVERY_HEIGHT || !same(accountAddress(offer.recovery.root, offer.recovery.pkSeed, RECOVERY_HEIGHT), offer.address)) {
    throw new WalletError('Link data is inconsistent. Start again.');
  }
  for (const client of [publicClient, crossCheck]) {
    const [root, pkSeed] = await readKey(offer.address, offer.slot, client);
    if (!same(root, key.root) || !same(pkSeed, key.pkSeed)) throw new WalletError('This device is not registered on that account yet.');
  }
  return offer;
}

/** New device side, after the user confirmed the account address matches the other device: save. */
export async function saveLink(device: NewDevice, offer: LinkOffer, password: string, expected: string | null): Promise<Session> {
  const gen = locks;
  const id = { address: offer.address, recovery: offer.recovery };
  const stored: Stored = {
    v: 4,
    ...id,
    ...(offer.legacy === true ? { legacy: true } : {}),
    slot: offer.slot,
    epoch: 0,
    leaves: b64(device.leaves),
    vault: await seal(device.secret, password, bindingOf(id, 'device')),
  };
  const before = (await load())?.address;
  await replaceWallet(expected, gen, async () => {
    await save(stored);
  });
  if (!before || !same(before, offer.address)) await kvSet(ACTIVITY, []);
  await sweepHandoff();
  if (locks !== gen) throw (device.secret.fill(0), device.tree.skSeed.fill(0), savedButLocked());
  startHeartbeat();
  return { address: offer.address, slot: offer.slot, epoch: 0, tree: device.tree, secret: device.secret, recovery: offer.recovery, vaultId: stored.vault.ct, legacy: stored.legacy };
}

export interface PendingLink {
  secret: string;
  id: string;
  key: DeviceKey;
  /** Six words the user compares with the ones on the new device. */
  fingerprint: string;
}

/** Existing device side, step 1: fetch and check the key behind a 20 character code. */
export async function fetchLink(typedCode: string): Promise<PendingLink> {
  const secret = parseLinkCode(typedCode);
  if (!secret) throw new WalletError('That code is incomplete or has a typo. Check all 20 characters on the new device.');
  const id = mailboxId(secret);
  const res = await fetch(`${API}/api/pair/${id}`, { headers: { 'x-quanta': '1' } });
  if (!res.ok) throw new WalletError('No device is waiting with that code. Codes expire after 10 minutes.');
  const body = (await res.json().catch(() => null)) as { key: DeviceKey; mac: Hex; offers?: unknown[] } | null;
  if (!body?.key) throw new WalletError('The link server returned an unexpected answer. Try again.');
  const { key, mac, offers } = body;
  if (key.height !== HEIGHT || !same(keyMac(secret, NET.id, key), mac)) {
    throw new WalletError('Link server returned a key that does not match the code.');
  }
  // Someone else already answered this code: it leaked. Start over.
  if ((offers?.length ?? 0) > 0) throw new WalletError('This code was already used. Get a new code on the new device.');
  return { secret, id, key, fingerprint: fingerprint(secret, key) };
}

/** Existing device side, step 2, after the user confirmed the fingerprint: register the device. Returns the confirm code to show. */
export async function approveLink(session: Session, link: PendingLink) {
  const { secret, id, key } = link;
  // Look again right before registering: nobody may have answered meanwhile,
  // and the key must still be the one whose words the user just compared.
  const again = await fetchLink(linkCode(secret));
  if (!same(again.key.root, key.root) || !same(again.key.pkSeed, key.pkSeed)) throw new WalletError('The waiting device changed. Start again.');
  const slot = await freeSlot(session.address);
  if (slot === null) throw new WalletError('All 15 device slots are in use. Remove a device first.');
  await submit(await prepare(session, [selfCall('addKey', [BigInt(slot), key.root, key.pkSeed, HEIGHT])], 'device'), { kind: 'link' });
  const offer: LinkOffer = { address: session.address, slot, recovery: session.recovery, nonce: newNonce(), ...(session.legacy ? { legacy: true } : {}) };
  const posted = await fetch(`${API}/api/pair/${id}`, { method: 'POST', headers: json, body: JSON.stringify(offer) }).catch(() => null);
  if (!posted?.ok) throw new WalletError('The device is registered but the link server did not take the offer. Remove it under Devices and try again.');
  return confirmCode(secret, offer.nonce, session.address, slot, key, session.recovery);
}

/** The fingerprint the new device shows next to its code. */
export const deviceFingerprint = (device: NewDevice, secret: string) => fingerprint(secret, pub(device.tree));

// ---------- unlock and sync ----------

export async function unlock(password: string): Promise<Session> {
  const gen = locks;
  const s = await load();
  if (!s) throw new WalletError('No wallet');
  await sweepHandoff();
  if (s.v !== 4 || s.recovery.height !== RECOVERY_HEIGHT || !same(accountAddress(s.recovery.root, s.recovery.pkSeed, RECOVERY_HEIGHT), s.address)) {
    throw tampered();
  }
  const secret = await open(s.vault, password, bindingOf(s, 'device'));
  const session: Session = {
    address: s.address,
    slot: s.slot,
    epoch: s.epoch,
    // Stored leaves that fail their spot check were changed on this device.
    tree: (() => {
      try {
        return loadKeyTree(secret, keyId(s.epoch), unb64(s.leaves), 4);
      } catch {
        throw (secret.fill(0), tampered());
      }
    })(),
    secret,
    recovery: s.recovery,
    vaultId: s.vault.ct,
    legacy: !!s.legacy,
  };
  if (s.setup) {
    let { pkSeed, next } = s.setup;
    if (!pkSeed || !next) {
      // Set up before v5.12: work out the public seeds once and store them.
      const master = await open(s.setup.vault, password, bindingOf(s, 'setup'));
      ({ pkSeed, next } = setupSeeds(master, s.setup.epoch, s.legacy));
      master.fill(0);
      await update(session, (x) => x.setup && ((x.setup.pkSeed = pkSeed), (x.setup.next = next)));
    }
    const { leaf, restore, epoch, chainNext } = s.setup;
    session.setup = { epoch, leaf, restore, chainNext, pkSeed: pkSeed!, next: next! };
  }
  // Every unlocked tab keeps a heartbeat. One that stopped without closing
  // cleanly means a crash, after which the browser may have lost the final
  // counter write while a signature was already out. Skip ahead.
  await skipAfterCrash(s.address, bytesToHex(session.tree.pkSeed), session.setup ? [session.setup.pkSeed] : []);
  if (locks !== gen) throw (wipe(session), locked());
  startHeartbeat();
  return session;
}

/**
 * Every live tab holds a Web Lock named after its key; the browser drops it
 * the moment the tab dies, so a key without its lock is a crash, after which
 * the browser may have lost the final counter write while a signature was
 * already out. Skip ahead, never into a device's rotation reserve.
 */
async function skipAfterCrash(address: Address, deviceSeed: Hex | null, others: Hex[]) {
  await withSigner(async () => {
    const keys = (await tx('kv', 'readonly', (st) => st.getAllKeys())) as string[];
    let crashed = false;
    const held = new Set(((await navigator.locks.query()).held ?? []).map((l) => l.name));
    // Markers from before multi chain (tab:<uuid>) belong to ApeChain.
    const ours = (k: string) => k.startsWith(TAB_PREFIX) || (NET.id === CHAINS[0].id && /^tab:[^:]+$/.test(k));
    for (const k of keys.filter((k) => ours(String(k)))) {
      if (!held.has(`quanta-${k}`)) {
        crashed = true;
        await tx('kv', 'readwrite', (st) => st.delete(k));
      }
    }
    if (!crashed) return;
    if (deviceSeed) {
      const f = await getFloor(address, deviceSeed);
      // Even into the rotation reserve: a lost write there must not be signed
      // again. If that uses up the tree, the device has to be linked again.
      await raiseFloor(address, deviceSeed, f + UNCLEAN_MARGIN);
    }
    for (const seed of others) await raiseFloor(address, seed, (await getFloor(address, seed)) + UNCLEAN_MARGIN);
  });
}

// Per chain: a crash on one chain must be noticed by that chain's next
// unlock, not cleared by an unlock on another.
const TAB_PREFIX = `tab:${NET.id}:`;
const TAB = `${TAB_PREFIX}${crypto.randomUUID()}`;
const HEARTBEAT_MS = 20_000;
let beat: ReturnType<typeof setInterval> | undefined;
/** Also called when a page comes back from the back/forward cache. */
export function startHeartbeat() {
  if (!beat) void navigator.locks.request(`quanta-${TAB}`, () => new Promise(() => {}));
  const pulse = () => kvSet(TAB, Date.now()).catch(() => {});
  void pulse();
  beat ??= setInterval(pulse, HEARTBEAT_MS);
}

/** Mark this tab closed cleanly (lock or page close). */
export function markClosed() {
  if (beat) clearInterval(beat);
  beat = undefined;
  // Commit at once: a write left pending while the page unloads may be dropped,
  // which would make the next unlock count a crash.
  return tx('kv', 'readwrite', (st) => {
    const r = st.delete(TAB);
    st.transaction.commit?.();
    return r;
  }).catch(() => {});
}

const tampered = () => new WalletError('Wallet data on this device was modified. Restore from your recovery phrase.');

export type Status = 'setup' | 'pending' | 'active' | 'removed' | 'superseded';

/**
 * Reconcile with the chain: find this device's slot, follow a rotation of its
 * key, detect removal, raise the leaf floor, and once the setup operation's
 * own EntryPoint event confirms it landed, wipe the phrase.
 */
export async function sync(session: Session): Promise<{ session: Session; status: Status }> {
  if (!(await isDeployed(session.address))) return { session, status: session.setup ? 'setup' : 'removed' };
  const all = await devices(session.address);
  // devices() merges both providers for warnings. Our own entry must be one
  // both report identically: one lying provider must not move our slot or
  // counter.
  let own = all.find((d) => ownEpoch(session, d.pkSeed) >= 0);
  if (own) {
    const [root, pkSeed] = await readKey(session.address, own.slot, crossCheck);
    const [root1, pkSeed1] = await readKey(session.address, own.slot);
    if (!same(root, own.root) || !same(pkSeed, own.pkSeed) || !same(root1, own.root) || !same(pkSeed1, own.pkSeed)) {
      throw new WalletError('The two network providers disagree about this device. Try again later.');
    }
  }
  if (!own) {
    if (!session.setup) return { session, status: 'removed' };
    // Our pending restore was overtaken: the recovery key moved on without us.
    const rec = all.find((d) => d.slot === 0);
    if (session.setup.restore && rec && !same(rec.pkSeed, session.setup.pkSeed)) return { session, status: 'superseded' };
    return { session, status: 'setup' };
  }

  const epoch = ownEpoch(session, own.pkSeed);
  if (epoch !== session.epoch) {
    // A rotation from this device landed after the app last saw it.
    const t = await tree(session.secret, epoch);
    if (!same(bytesToHex(t.tree.root), own.root)) throw tampered();
    await update(session, (s) => ((s.epoch = epoch), (s.leaves = b64(t.leaves))));
    // Its counter may have lost writes along with the epoch: skip ahead.
    const seed = bytesToHex(t.tree.pkSeed);
    await withSigner(async () => raiseFloor(session.address, seed, (await getFloor(session.address, seed)) + UNCLEAN_MARGIN));
    session.tree.skSeed.fill(0);
    session = { ...session, epoch, tree: t.tree };
  } else if (!same(bytesToHex(session.tree.root), own.root)) {
    throw tampered();
  }

  if (own.slot !== session.slot) {
    await update(session, (s) => (s.slot = own.slot));
    session = { ...session, slot: own.slot };
  }

  if (session.setup && (await setupLanded(session, own))) {
    await update(session, (s) => delete s.setup);
    session.setup.master?.fill(0);
    session.setup.tree?.skSeed.fill(0);
    session = { ...session, setup: undefined };
  }

  const { address } = session;
  const seed = bytesToHex(session.tree.pkSeed);
  // Only this device signs for its slot, so the chain counter can only be far
  // ahead of ours after a crash or a lying RPC. Raise it only if a second
  // provider agrees; a counter beyond the tree is ignored outright.
  const local = await getFloor(address, seed);
  if (own.nextLeaf > local && own.nextLeaf <= 1 << HEIGHT) {
    const [[, , a], [, , b]] = await Promise.all([readKey(address, own.slot), readKey(address, own.slot, crossCheck)]).catch(
      () => [[0, 0, 0], [0, 0, 0]] as const,
    );
    const next = Math.min(Number(a), Number(b)); // both providers must agree on any raise
    if (next > local) await withSigner(() => raiseFloor(address, seed, next));
  }
  return { session, status: own.activeAfter * 1000 > Date.now() ? 'pending' : 'active' };
}

/**
 * Has the setup really landed? Create: our key sits in a slot. Restore: also
 * the recovery key moved off the tree we sign with. Both providers must agree
 * before the phrase is wiped, since that can not be undone.
 */
async function setupLanded(session: Session, own: Device) {
  const setup = session.setup!;
  const checks = [publicClient, crossCheck].map(async (client) => {
    const [root, pkSeed] = await readKey(session.address, own.slot, client);
    if (!same(root, own.root) || !same(pkSeed, own.pkSeed)) return false;
    if (!setup.restore) return true;
    // Our restore landed if slot 0 now holds a recovery key that came from our
    // phrase at a later epoch: only our second step installs one, and it
    // resets every device in the same operation.
    const [, recSeed] = await readKey(session.address, 0, client);
    return setup.next.some((seed) => same(recSeed, seed));
  });
  try {
    return (await Promise.all(checks)).every(Boolean);
  } catch {
    return false;
  }
}

/** Epoch of this device's secret that produced `pkSeed`, looking a few rotations ahead, or -1. */
function ownEpoch(session: Session, pkSeed: Hex) {
  for (let e = session.epoch; e <= session.epoch + 4; e++) if (same(bytesToHex(publicSeed(session.secret, keyId(e))), pkSeed)) return e;
  return -1;
}

/** Phrases held by running setup steps, so locking wipes them even mid flow. */
const setupSecrets = new Set<{ master: Uint8Array; tree: KeyTree }>();
/** Bumped on every lock: long flows compare it to stop, and drop what they made, once locked. */
let locks = 0;
export const lockCount = () => locks;
const locked = () => new WalletError('The wallet was locked. Unlock it and try again.');
const savedButLocked = () => new WalletError('Your wallet is saved, but it locked meanwhile. Unlock it to continue.');

export function lock(session?: Session | null) {
  locks++;
  void markClosed();
  for (const x of setupSecrets) (x.master.fill(0), x.tree.skSeed.fill(0));
  if (session) wipe(session);
}

/** Zero one session's secrets and nothing else: for a result that arrived after a lock. */
export function wipe(session: Session) {
  session.secret.fill(0);
  session.tree.skSeed.fill(0);
  session.setup?.master?.fill(0);
  session.setup?.tree?.skSeed.fill(0);
}

// ---------- account ----------

function checkGas(op: Pick<UserOperation<'0.7'>, 'preVerificationGas' | 'verificationGasLimit' | 'callGasLimit' | 'factory' | 'paymaster' | 'maxFeePerGas'>) {
  if (
    (op.paymaster && !same(op.paymaster, PAYMASTER)) ||
    op.preVerificationGas > MAX_PVG ||
    op.verificationGasLimit > (op.factory ? MAX_VGL_WITH_DEPLOY : MAX_VGL_DEPLOYED) ||
    op.callGasLimit > MAX_CGL ||
    op.maxFeePerGas > MAX_FEE_PER_GAS
  ) {
    throw new WalletError('The relayer asked for an unusually high fee. Nothing was signed.');
  }
}

type Signer = 'device' | 'recovery' | 'rotation';

async function toQuantaAccount(session: Session, signer: Signer): Promise<SmartAccount> {
  const recovery = signer === 'recovery';
  if (recovery && !session.setup) throw new WalletError('Setup is already complete');
  if (recovery && !session.setup!.tree) throw new WalletError('Enter your password to finish setup.');
  const t = recovery ? session.setup!.tree! : session.tree;
  const slot = recovery ? 0 : session.slot;
  const seed = bytesToHex(t.pkSeed);
  if (!recovery && slot === 0) throw new WalletError('This device is not active yet');
  // Creating signs upward from leaf 0 and must never reach the window that a
  // restore of a never activated account draws from.
  // Stay below a restore's margin too: someone can deploy the account around
  // our recovery key while refusing our activations, and a restore elsewhere
  // then starts at leaf 32.
  if (recovery && !session.setup!.restore && (await getFloor(session.address, seed)) >= recBase(session.setup!.epoch, session.legacy) + CREATE_LIMIT) {
    throw new WalletError('Too many activation attempts on this device. Restore with your recovery phrase instead.');
  }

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
          args: [session.recovery.root, session.recovery.pkSeed, RECOVERY_HEIGHT],
        }),
      };
    },
    // Everything executes through executeUserOp so the account knows the signer.
    async encodeCalls(calls) {
      return concat([EXECUTE, encodeAbiParameters(CALLS, [calls.map((c) => ({ target: c.to, value: c.value ?? 0n, data: c.data ?? '0x' }))])]);
    },
    async getStubSignature() {
      // Right size, wrong content, only for gas estimation. Uses the next leaf
      // so validation runs the full verification path a real signature would.
      const zero = new Uint8Array(32);
      const leaf = Math.min(await getFloor(session.address, seed), (1 << t.height) - 1);
      return bytesToHex(encodeSignature({ leaf, ots: Array(LEN).fill(zero), path: Array(t.height).fill(zero) }, slot));
    },
    async signUserOperation(params) {
      const { chainId = NET.id, ...op } = params;
      // A signature binds the chain id: never sign one for another chain.
      if (chainId !== NET.id) throw new WalletError('Unexpected chain. Nothing was signed.');
      checkGas(op);
      if (op.nonce >> 64n !== BigInt(slot)) throw new WalletError('Unexpected nonce lane. Nothing was signed.');
      const hash = getUserOperationHash({
        chainId,
        entryPointAddress: entryPoint07Address,
        entryPointVersion: '0.7',
        userOperation: { ...op, sender: session.address },
      });
      return withSigner(async () => {
        const now = await load();
        if (!now || !same(now.address, session.address) || now.vault.ct !== session.vaultId || (!recovery && (now.epoch !== session.epoch || now.slot !== slot))) {
          throw new WalletError('Wallet changed in another tab. Reload to continue.');
        }
        // The recovery key only signs while setup is still pending in storage.
        if (recovery && (!now.setup || now.setup.epoch !== session.setup!.epoch)) throw new WalletError('Setup is already complete. Reload to continue.');
        if (recovery) {
          const setup = session.setup!;
          await raiseFloor(session.address, seed, setup.leaf);
          if (await deployedAgreed(session.address)) {
            // Read slot 0 from both providers; a lying RPC must not steer which
            // leaf we sign with.
            const [a, b] = await Promise.all([readKey(session.address, 0), readKey(session.address, 0, crossCheck)]);
            if (!same(a[0], b[0]) || !same(a[1], b[1]) || a[2] !== b[2]) throw new WalletError('The two network providers disagree about this account. Try again later.');
            const [chainRoot, chainSeed, chainNext] = a;
            if (!same(chainSeed, seed)) {
              // Rotated to one of our own next keys: this restore already finished.
              if (setup.restore && setup.next.some((x) => same(x, chainSeed))) throw new WalletError('A restore of this wallet already finished. Reload to continue.');
              throw new WalletError('Another restore of this wallet finished first. Restore again.');
            }
            if (!same(chainRoot, bytesToHex(t.root))) throw tampered();
            const floor = await getFloor(session.address, seed);
            // Our own operations only ever leave the counter at setup.chainNext
            // or within (setup.leaf, floor]. Anything else means another restore
            // is signing with this same recovery key right now.
            const ours = chainNext === setup.chainNext || (chainNext > setup.leaf && chainNext <= floor);
            if (!ours) {
              throw new WalletError('Another restore of this wallet is in progress. Finish it on that device, or wait and restore again.');
            }
          } else if (!same(bytesToHex(t.root), session.recovery.root)) {
            throw tampered();
          }
        }
        const n = await getFloor(session.address, seed);
        if (n >= (signer === 'device' ? SEND_LIMIT : 1 << t.height)) {
          throw new WalletError(signer === 'device' ? 'Only the keys reserved for rotation are left. Rotate your key first.' : 'Key tree exhausted');
        }
        // Checked again under the lock: two tabs or a crash bump can pass the early check.
        if (signer === 'recovery' && !session.setup!.restore && n >= recBase(session.setup!.epoch, session.legacy) + CREATE_LIMIT) {
          throw new WalletError('Too many activation attempts on this device. Restore with your recovery phrase instead.');
        }
        // The shared first recovery key: never a leaf outside this chain's
        // share, which another chain may sign with.
        if (recovery && inShare(session.setup!.epoch, session.legacy) && (n < PART0 || n >= PART0 + RECOVERY_PART)) {
          throw new WalletError('The recovery key would sign outside this chain\'s share. Nothing was signed.');
        }
        await raiseFloor(session.address, seed, n + 1); // on disk before the signature exists
        // Wiped by lock while a flow was waiting: stop before spending a leaf.
        if (!t.skSeed.some((b) => b !== 0)) throw new WalletError('The wallet was locked. Unlock it and try again.');
        return bytesToHex(encodeSignature(signWithLeaf(t, n, hexToBytes(hash)), slot));
      });
    },
    async signMessage() {
      throw new WalletError('Quanta accounts do not sign messages (no ERC 1271)');
    },
    async signTypedData() {
      throw new WalletError('Quanta accounts do not sign typed data (no ERC 1271)');
    },
  });
}

type KeyFn = 'addKey' | 'rotateKey' | 'removeKey' | 'resetDevices';
const selfCall = (fn: KeyFn, args: readonly unknown[]): Call => ({
  to: '0x' as Address, // replaced with the account address in prepare
  data: encodeFunctionData({ abi: accountAbi, functionName: fn, args } as never),
});

export const activity = async (): Promise<Activity[]> => (await kvGet<Activity[]>(ACTIVITY)) ?? [];

/** Address book. Not secret, so it stays readable while locked; it belongs to this browser only. */
export type Contact = { name: string; address: Address };
export const contacts = async (): Promise<Contact[]> => (await kvGet<Contact[]>('contacts')) ?? [];
export async function saveContact(c: Contact, replacing?: Address) {
  const name = c.name.trim().slice(0, 40);
  if (!name) throw new WalletError('Give the contact a name.');
  if (!isAddress(c.address, { strict: false })) throw new WalletError('That is not a valid address.');
  const address = getAddress(c.address);
  const list = (await contacts()).filter((x) => !same(x.address, replacing ?? address));
  const clash = list.find((x) => same(x.address, address));
  if (clash) throw new WalletError(`That address is already saved as ${clash.name}.`);
  await kvSet('contacts', [...list, { name, address }].sort((x, y) => x.name.localeCompare(y.name)));
}
export const deleteContact = async (address: Address) =>
  kvSet('contacts', (await contacts()).filter((x) => !same(x.address, address)));
// Activity is read, changed and written under the signer lock, so two tabs
// never lose each other's pending records.
function record(a: Activity) {
  return withSigner(async () => {
    const list = await activity();
    const i = list.findIndex((x) => x.userOpHash === a.userOpHash);
    if (i >= 0) {
      // Merge against what is stored now, not a caller's stale copy: a record
      // the user was told was not sent (or not confirmed) that turns out
      // landed always raises the surprise, whichever write comes last.
      const cur = list[i];
      const final = (x: Activity) => x.status === 'success' || x.status === 'failed';
      const told = cur.status === 'refused' || (cur.status === 'unknown' && !cur.shown) || (!!cur.told && !cur.shown);
      let next = a;
      if (final(cur) && !final(a)) {
        // A landed record is final: a write built from an older read never
        // downgrades it; a refusal arriving late only raises the warning.
        next = a.status === 'refused' ? { ...cur, surprise: cur.surprise || (cur.status === 'success' && !cur.shown) } : cur;
      } else if (a.status === 'success' && told && !a.shown) {
        next = { ...a, surprise: true };
      }
      // The warning is sticky: only the explicit "shown" step clears it.
      if (cur.surprise && !a.shown) next = { ...next, surprise: true };
      list[i] = next;
    } else list.unshift(a);
    await kvSet(ACTIVITY, list.slice(0, 100));
  });
}


function friendly(e: unknown, paid = false): Error {
  const text = String((e as { details?: string }).details || (e as Error).message || e);
  // A paymaster paid reset never needs the account's APE: relayer text must
  // not push a restore toward funding an account a lost device can sweep.
  if (paid && text.includes('AA21')) return new WalletError('The free recovery reset was refused just now. Try again later.');
  if (text.includes('AA21')) return new WalletError(`Not enough ${NET.symbol} to cover the network fee.`);
  if (text.includes('AA22')) return new WalletError('This device is not active yet. Newly linked devices wait 24 hours before they can sign.');
  if (text.includes('AA25')) return new WalletError('Another transaction from this device is in flight. Try again shortly, from this device.');
  // Relayer text alone never moves a restore to the self paid reset.
  if (/AA3\d/.test(text)) return new WalletError('The free recovery reset was refused just now. Try again later.');
  if (text.includes('already pending')) return new WalletError('Wait for your previous transaction to confirm, then try again from this device.');
  if (/rate limited/.test(text)) return new WalletError('Too many requests. Wait a minute and try again from this device: check Activity before sending it from another one.');
  // Temporary: never a reason to fund an account a thief may still sweep.
  if (/used up for today/.test(text)) return new WalletError(`The free recovery reset is busy today. Try again later; do not send ${NET.symbol} to this account while a lost device is still on it.`);
  if (/recent recovery reset/.test(text)) return new WalletError('A recovery reset failed recently. Try again in an hour.');
  // Never show text from the relayer or an RPC: it could be crafted to mislead.
  return new WalletError('The network could not take this transaction. Try again in a few minutes, from this device: check Activity before sending it from another one.');
}

/** A relayer answer that proves the operation was not broadcast. */
function refused(e: unknown) {
  const err = e as { code?: number; cause?: { code?: number }; details?: string; message?: string };
  const code = err.code ?? err.cause?.code;
  const text = String(err.details ?? err.message ?? '');
  return code === -32602 || code === -32500 || code === -32601 || /already pending|relayer busy|rate limited/.test(text);
}

/**
 * The EntryPoint event for an operation, found through the primary provider
 * and confirmed against the second one's copy of that transaction's receipt,
 * so neither provider alone can make a landed operation look failed.
 */
async function findOp(hash: Hex, fromBlock: bigint) {
  const [log] = await publicClient.getContractEvents({
    address: entryPoint07Address,
    abi: entryPoint07Abi,
    eventName: 'UserOperationEvent',
    args: { userOpHash: hash },
    fromBlock: fromBlock > 0n ? fromBlock : 0n,
  });
  if (!log) return undefined;
  const receipt = await crossCheck.getTransactionReceipt({ hash: log.transactionHash });
  const confirmed = parseEventLogs({ abi: entryPoint07Abi, eventName: 'UserOperationEvent', logs: receipt.logs }).find(
    (l) => same(l.args.userOpHash, hash) && same(l.address, entryPoint07Address),
  );
  // Both must agree on the outcome: neither alone can make a landed payment look failed.
  if (!confirmed || confirmed.args.success !== log.args.success) throw new WalletError('providers disagree about this operation');
  return { success: confirmed.args.success === true, txHash: log.transactionHash };
}

/** Settle pending activity from the chain. A used nonce means landed or replaced. */
export async function reconcile(session: Session) {
  const pending = (await activity()).filter((a) => a.status === 'pending' || a.status === 'unknown' || a.status === 'refused');
  if (pending.length === 0) return;
  const latest = await publicClient.getBlockNumber();
  for (const a of pending) await settleRecord(session, a, latest).catch(() => {});
}

/** One record; a provider failing on it must not stop the others. */
async function settleRecord(session: Session, a: Activity, latest: bigint) {
  {
    if (a.nonce !== undefined) {
      const n = BigInt(a.nonce);
      if (n >= (await accountNonce(session.address, Number(n >> 64n)))) return;
    }
    const r = await findOp(a.userOpHash, latest - LOOKBACK);
    if (r) {
      await record({ ...a, ...r, status: r.success ? 'success' : 'failed', surprise: (a.status !== 'pending' || (!!a.told && !a.shown)) && r.success });
    } else if ((a.status === 'pending' || a.status === 'refused') && a.nonce !== undefined) {
      // The nonce moved on but no event was found. That should mean another
      // operation took the nonce, but a lying or lagging RPC can hide a landed
      // one. Never call it failed: once a second provider confirms the nonce
      // moved, show it as unconfirmed so nobody resends on a guess.
      const n = BigInt(a.nonce);
      const moved = await crossCheck
        .readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [session.address, n >> 64n] })
        .catch(() => 0n);
      if (moved > n) await record({ ...a, status: 'unknown' });
    }
  }
}

export interface Prepared {
  account: SmartAccount;
  op: UserOperation<'0.7'>;
  /** Most the network fee can be, in wei. */
  maxFee: bigint;
}

async function prepare(session: Session, calls: Call[], signer: Signer, callGas?: bigint, paidByPaymaster = false, outsideFunds = false): Promise<Prepared> {
  await reconcile(session).catch(() => {});
  if ((await activity()).some((a) => a.status === 'pending' && Date.now() - a.time < PENDING_HOLD_MS)) {
    throw new WalletError('Your last transaction is still confirming. Check Activity, then try again.');
  }
  // A transaction reported as not sent that landed after all: say so once
  // before signing anything else, so nobody pays twice on a wrong answer.
  const surprise = (await activity()).find((a) => a.surprise);
  if (surprise) {
    await record({ ...surprise, surprise: false, shown: true });
    throw new WalletError('An earlier transaction may have gone through after all. Check Activity before sending again.');
  }
  calls = calls.map((c) => (c.to === '0x' ? { ...c, to: session.address } : c));
  // Every signature spends a leaf, even one the relayer then refuses, so wait
  // out the relayer's lock on this account before signing anything.
  // Paying from another wallet never touches the relayer, so its lock does not apply.
  for (let i = 0; !outsideFunds; i++) {
    const busy = await bundler.request({ method: 'quanta_busy', params: [session.address, signer === 'recovery' ? 0 : session.slot] } as never).catch(() => false);
    if (!busy) break;
    if (i >= 20) throw new WalletError('Wait for your previous transaction to confirm.');
    await new Promise((r) => setTimeout(r, 3000));
  }
  if (paidByPaymaster) {
    // Both providers must agree before the restore moves to a self paid reset.
    const [last, other] = await Promise.all(
      [publicClient, crossCheck].map((c) => c.readContract({ address: PAYMASTER, abi: paymasterAbi, functionName: 'lastReset', args: [session.address] })),
    );
    if (last !== other) throw new WalletError('The two network providers disagree about this account. Try again shortly.');
    if (last !== 0n && Number(last) + PAYMASTER_INTERVAL_S > Date.now() / 1000) {
      throw new WalletError('PAYMASTER: the free recovery reset was already used this month.');
    }
  }
  const account = await toQuantaAccount(session, signer);
  // Paying from another wallet: fixed limits instead of the relayer's
  // estimate. Unused gas stays in the account's deposit or goes back to the
  // paying wallet as the bundle's beneficiary.
  const gas = outsideFunds
    ? { verificationGasLimit: (await deployedAgreed(session.address)) ? 350_000n : 2_400_000n, callGasLimit: callGas ?? 400_000n, preVerificationGas: 200_000n }
    : {};
  const op = (await bundler.prepareUserOperation({ account, calls, ...gas }).catch((e) => {
    throw friendly(e, paidByPaymaster);
  })) as UserOperation<'0.7'>;
  if (callGas) op.callGasLimit = callGas;
  // Unused call gas still pays the bundler 10%: an ordinary operation never
  // needs more than this, so a padded estimate is refused rather than signed.
  else if (op.callGasLimit > DEVICE_CALL_GAS_CAP) throw new WalletError('The relayer asked for an unusually high fee. Nothing was signed.');
  if (paidByPaymaster) {
    // QuantaPaymaster pays this recovery reset, so a drained account can still run it.
    op.paymaster = PAYMASTER;
    op.paymasterVerificationGasLimit = 200_000n;
    op.paymasterPostOpGasLimit = 60_000n;
    op.paymasterData = '0x';
    op.preVerificationGas += 2_000n; // paymasterAndData adds calldata
  }
  // If the chain nonce skips past an operation of ours still pending in this
  // lane, a second provider has to confirm it before we sign a new one.
  const agreedNow = await agreedNonce(op.sender, op.nonce);
  await withSigner(() => refuseSurprise(agreedNow));
  const lane = op.nonce >> 64n;
  const skipped = (await activity()).some(
    (a) => a.status === 'pending' && a.nonce !== undefined && BigInt(a.nonce) >> 64n === lane && BigInt(a.nonce) < op.nonce,
  );
  if (skipped) {
    const confirmed = await crossCheck.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [session.address, lane] });
    if (confirmed < op.nonce) throw new WalletError('Your last transaction is still confirming. Try again shortly.');
  }
  checkGas(op);
  const maxFee = (op.preVerificationGas + op.verificationGasLimit + op.callGasLimit) * op.maxFeePerGas;
  // Refuse here, before a leaf is spent, what the EntryPoint would refuse later.
  if (paidByPaymaster) {
    // Passing: wait for fees to fall rather than move to a reset a thief can race.
    if (op.maxFeePerGas > PAYMASTER_MAX_FEE) throw new WalletError('Network fees are too high for the free recovery reset right now. Try again later.');
  } else if (!outsideFunds) {
    // The higher figure from either provider: a lying one can then only make
    // the amount we ask for smaller (the operation fails), never larger.
    const read = (c: typeof publicClient) =>
      Promise.all([
        c.getBalance({ address: session.address }),
        c.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'balanceOf', args: [session.address] }),
      ]);
    const [[b1, d1], [b2, d2]] = await Promise.all([read(publicClient), read(crossCheck)]);
    const balance = b1 > b2 ? b1 : b2;
    const deposit = d1 > d2 ? d1 : d2;
    // The deposit can pay the fee but not the amount sent.
    const value = calls.reduce((t, c) => t + (c.value ?? 0n), 0n);
    const need = value + (maxFee > deposit ? maxFee - deposit : 0n);
    if (balance < need) {
      throw new WalletError(
        signer === 'recovery'
          ? `Not enough ${NET.symbol} for this reset. Send ${formatEther(need - balance)} ${NET.symbol} to the account, no more: a lost device still on the account can take anything extra. Then finish the restore at once.`
          : `Not enough ${NET.symbol} to cover the amount and the network fee.`,
      );
    }
  }
  return { account, op, maxFee };
}

/**
 * Only this device signs in its lane, so a record the wallet reported as not
 * sent (refused, or unknown and not yet shown) whose nonce is below the next
 * one did land. Say so once, and sign nothing until the user has seen it.
 */
/**
 * The lane's next nonce, only when both providers agree on it: one lying read
 * can neither make a refused record look landed (stalling retries) nor hide
 * one that did land (inviting a second payment). On disagreement nothing is
 * signed and no record changes.
 */
async function agreedNonce(sender: Address, primary: bigint) {
  const read = (c: typeof publicClient) =>
    c.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [sender, primary >> 64n] }).catch(() => undefined);
  const [now, other] = await Promise.all([read(publicClient), read(crossCheck)]);
  if (other === undefined || now === undefined) throw new WalletError('Could not reach the network providers. Try again shortly.');
  // Both moved past what this operation was prepared at: something of ours
  // landed meanwhile (often an earlier attempt). Never call that a disagreement.
  if (now === other && now > primary) throw new WalletError('An earlier transaction went through while you were reviewing. Check Activity before sending again.');
  if (other !== primary || now !== primary) throw new WalletError('The two network providers disagree about this account. Try again shortly.');
  return primary;
}

/** Remember the user was told this operation may have been sent. */
function markTold(userOpHash: Hex) {
  return withSigner(async () => {
    const list = await activity();
    const x = list.find((y) => y.userOpHash === userOpHash);
    if (!x) return;
    if (x.status === 'pending' || x.status === 'unknown') x.told = true;
    // Already settled as landed before the error reached us: the user was just
    // told it may not have gone through, so warn before the next signature.
    else if (x.status === 'success' && !x.shown) x.surprise = true;
    else return;
    await kvSet(ACTIVITY, list);
  });
}

/** Call only while holding the signer lock: it writes the list directly (Web Locks are not reentrant). */
async function refuseSurprise(nonce: bigint) {
  const lane = nonce >> 64n;
  const list = await activity();
  // A nonce one of our own landed operations took explains a refused record
  // (a refused paid reset followed by the self paid one, say).
  const landed = new Set(list.filter((a) => a.status === 'success' || a.status === 'failed').map((a) => a.nonce));
  const hit = list.filter(
    (a) =>
      a.surprise ||
      ((a.status === 'refused' || a.status === 'pending' || (a.status === 'unknown' && !a.shown)) &&
        a.nonce !== undefined &&
        !landed.has(a.nonce) &&
        // Another lane (an earlier slot of this device) blocks whatever its
        // nonce, except a pending record whose nonce may simply never be used.
        (BigInt(a.nonce) >> 64n === lane ? BigInt(a.nonce) < nonce : a.status !== 'pending')),
  );
  if (hit.length === 0) return;
  const seen = new Set(hit);
  await kvSet(
    ACTIVITY,
    list.map((a) => (seen.has(a) ? { ...a, status: a.status === 'refused' ? ('unknown' as const) : a.status, surprise: false, shown: true } : a)),
  );
  throw new WalletError('An earlier transaction may have gone through after all. Check Activity before sending again.');
}

/** Sends a signed operation some other way than the relayer; returns its userOpHash. */
type Sender = ((op: UserOperation<'0.7'>) => Promise<Hex>) & { funds?: (op: UserOperation<'0.7'>) => Promise<void> };
/** A wallet refusal anywhere in the error chain (viem wraps it), or a send stopped for being on the wrong chain. */
const rejected = (e: unknown) => {
  let x = e as { code?: number; name?: string; cause?: unknown } | undefined;
  for (let depth = 0; x && depth < 10; depth++, x = x.cause as typeof x) {
    if (x.code === 4001 || x.name === 'UserRejectedRequestError' || x.name === 'ChainMismatchError') return true;
  }
  return false;
};

async function submit({ account, op }: Prepared, entry: Pick<Activity, 'kind' | 'to' | 'value'>, send?: Sender) {
  const userOpHash = getUserOperationHash({
    chainId: NET.id,
    entryPointAddress: entryPoint07Address,
    entryPointVersion: '0.7',
    userOperation: op,
  });
  // Claim the record before signing, atomically, so neither a resubmission
  // nor a second tab can ever sign and send the same operation twice.
  const a: Activity = { ...entry, userOpHash, nonce: op.nonce.toString(), time: Date.now(), status: 'pending' };
  await reconcile({ address: op.sender } as Session).catch(() => {});
  const agreed = await agreedNonce(op.sender, op.nonce);
  // Before a leaf is spent: the paying wallet must hold enough.
  await send?.funds?.(op);
  await withSigner(async () => {
    // Again under the lock: a refused operation may have landed while the
    // review was open.
    await refuseSurprise(agreed);
    const list = await activity();
    // The same operation again (fees and gas often repeat exactly) may be
    // signed afresh, at a new leaf, if the earlier attempt was refused, or is
    // pending past the hold with its nonce still unused on both providers:
    // the nonce lane lets at most one of them land.
    const prior = list.find((x) => x.userOpHash === userOpHash);
    if (prior) {
      let retry = prior.status === 'refused';
      if (!retry && (prior.status === 'unknown' || (prior.status === 'pending' && Date.now() - prior.time > PENDING_HOLD_MS))) {
        const lane = op.nonce >> 64n;
        const seen = await Promise.all(
          [publicClient, crossCheck].map((c) =>
            c.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [op.sender, lane] }),
          ),
        );
        retry = seen.every((n) => n <= op.nonce);
      }
      if (!retry) throw new WalletError('This transaction was already submitted. Check Activity.');
      const others = list.filter((x) => x.userOpHash !== userOpHash);
      await kvSet(ACTIVITY, [a, ...others].slice(0, 100));
      return;
    }
    await kvSet(ACTIVITY, [a, ...list].slice(0, 100));
  });
  let signature: Hex;
  try {
    signature = await account.signUserOperation(op);
  } catch (e) {
    await record({ ...a, status: 'refused' });
    throw e;
  }
  // A signature exists from here on: whatever goes wrong, never invite a
  // retry that could pay twice. Only our own messages (which already say
  // whether it was sent) pass through; anything else may have been sent.
  try {
    const from = (await publicClient.getBlockNumber()) - 5n;
    const sending = send
      ? send({ ...op, signature })
      : bundler.request({ method: 'eth_sendUserOperation', params: [formatUserOperationRequest({ ...op, signature }), entryPoint07Address] }, { retryCount: 0 });
    const returned = await sending
      .catch(async (e) => {
        // The user turned the transaction down in their other wallet: not sent.
        if (send && rejected(e)) {
          await record({ ...a, status: 'refused' });
          throw Object.assign(new WalletError('The transaction was rejected in your other wallet.'), { notSent: true });
        }
        // Only a definite refusal means the operation can not land. Anything else
        // (timeouts, network errors, an unclear relayer failure) stays pending and
        // is settled from the chain by nonce, so a retry can never pay twice.
        // Never delete a signed record: a lying relayer could have broadcast it
        // anyway. Mark it, and reconcile still settles it from the chain.
        if (refused(e)) {
          await record({ ...a, status: 'refused' });
          throw Object.assign(friendly(e, op.paymaster === PAYMASTER), { notSent: true });
        }
        throw new WalletError('This transaction may have been sent. Check Activity before trying again.');
      });
    if (typeof returned !== 'string' || !same(returned, userOpHash)) throw new WalletError('The relayer answered for a different operation. Check Activity.');

    // Wait for the EntryPoint event ourselves rather than trusting a relayer receipt.
    for (let i = 0; i < 60; i++) {
      const r = await findOp(userOpHash, from).catch(() => undefined);
      if (r) {
        await record({ ...a, ...r, status: r.success ? 'success' : 'failed' });
        if (!r.success) throw new WalletError('Transaction reverted');
        return r.txHash;
      }
      await new Promise((res) => setTimeout(res, 2000));
    }
    throw new WalletError('Submitted but not confirmed yet. Check Activity before sending again.');
  } catch (e) {
    if (!(e as { notSent?: boolean }).notSent) await markTold(userOpHash).catch(() => {});
    if (e instanceof WalletError) throw e;
    throw new WalletError('This transaction may have been sent. Check Activity before trying again.');
  }
}

/**
 * Finish setup, signed by the recovery key.
 * Create: one operation deploys the account and registers this device.
 * Restore: first an operation that only removes every device. It carries no
 * new key material, so a thief racing it in the same bundle has nothing to
 * pre empt, and QuantaPaymaster pays for it so a thief can not drain the fee
 * first (falling back to the account's own balance if the paymaster refuses). Once no device is left, a second operation rotates the recovery
 * key to an unused epoch and registers this device.
 */
/**
 * Funds and runs operations through QuantaRescue from another wallet (an
 * injected EIP 1193 provider), in one transaction: a thief holding a device
 * can not sweep funds that are never left in the account, and this needs
 * neither the relayer nor its sponsorship budget.
 */
async function rescueSender(eth: EIP1193Provider): Promise<Sender> {
  // Connect and switch to ApeChain before anything is signed, so turning the
  // wallet down here costs no recovery leaf.
  const wc = createWalletClient({ chain: NET.viem, transport: custom(eth) });
  let from: Address;
  let chain: number;
  try {
    [from] = await wc.requestAddresses();
    if ((await wc.getChainId()) !== NET.id) await wc.switchChain({ id: NET.id }).catch(() => wc.addChain({ chain: NET.viem }));
    chain = await wc.getChainId();
  } catch {
    // Never show the other wallet's own text: it is not ours to vouch for.
    throw new WalletError('Your other wallet did not connect. Nothing was signed.');
  }
  if (!from || chain !== NET.id) throw new WalletError(`Switch your other wallet to ${NET.name}, then try again. Nothing was signed.`);
  const requiredOf = (op: UserOperation<'0.7'>) => (op.verificationGasLimit + op.callGasLimit + op.preVerificationGas) * op.maxFeePerGas;
  const sender: Sender = async (op) => {
    const required = requiredOf(op);
    await wc.writeContract({
      account: from,
      chain: NET.viem,
      address: RESCUE,
      abi: rescueAbi,
      functionName: 'depositAndHandle',
      args: [op.sender, required, [toPackedUserOperation(op)], from],
      value: required,
    });
    return getUserOperationHash({ chainId: NET.id, entryPointAddress: entryPoint07Address, entryPointVersion: '0.7', userOperation: op });
  };
  sender.funds = async (op) => {
    // The outer transaction burns about as much gas again as the operation.
    const need = requiredOf(op) * 2n;
    const have = await publicClient.getBalance({ address: from });
    if (have < need) throw new WalletError(`Your other wallet needs ${formatEther(need - have)} more ${NET.symbol} for this step. Nothing was signed.`);
  };
  return sender;
}

export async function finishSetup(session: Session, password: string, eth?: EIP1193Provider): Promise<Session> {
  if (!session.setup) return session;
  // The phrase is decrypted only for these signatures and wiped right after.
  const gen = locks;
  const s = await load();
  if (!s?.setup) return session;
  const send = eth ? await rescueSender(eth) : undefined;
  if (locks !== gen) throw locked();
  const master = await open(s.setup.vault, password, bindingOf(s, 'setup'));
  if (locks !== gen) throw (master.fill(0), locked());
  let tree: KeyTree;
  let legacyNow = false;
  try {
    tree = loadKeyTree(master, keyId(s.setup.epoch, RECOVERY_HEIGHT, s.legacy), unb64(s.setup.leaves), 4);
  } catch (e) {
    // Moved by 0.5.32, which did not mark legacy wallets: its leaves only
    // match the ApeChain bound key. The spot check decides, never a guess.
    if (s.legacy || NET.id !== CHAINS[0].id) throw (master.fill(0), e);
    try {
      tree = loadKeyTree(master, keyId(s.setup.epoch, RECOVERY_HEIGHT, true), unb64(s.setup.leaves), 4);
    } catch {
      throw (master.fill(0), e);
    }
    legacyNow = true;
  }
  // Registered before anything below waits, so a lock wipes them.
  const held = { master, tree };
  setupSecrets.add(held);
  try {
    if (legacyNow) {
      const seeds = setupSeeds(master, s.setup.epoch, true);
      await update(session, (x) => ((x.legacy = true), x.setup && ((x.setup.pkSeed = seeds.pkSeed), (x.setup.next = seeds.next))));
      if (locks !== gen) throw locked();
      session = { ...session, legacy: true, setup: { ...session.setup!, ...seeds } };
    }
    // From what is stored now: another tab may have marked the wallet legacy since this one unlocked.
    if (!legacyNow && s.legacy) session = { ...session, legacy: true, setup: { ...session.setup!, pkSeed: s.setup.pkSeed ?? session.setup!.pkSeed, next: s.setup.next ?? session.setup!.next } };
    const out = await finishSetupWith({ ...session, setup: { ...session.setup!, master, tree } }, send);
    if (locks !== gen) throw locked();
    return out;
  } finally {
    master.fill(0);
    tree.skSeed.fill(0);
    setupSecrets.delete(held);
  }
}

async function finishSetupWith(session: Session, send?: Sender): Promise<Session> {
  const setup = session.setup!;
  const k = pub(session.tree);
  if (setup.restore) {
    // Slot 0 already rotated to one of this phrase's next keys, as both
    // providers agree: a restore finished. Never reset (or ask for APE) again.
    if (await deployedAgreed(session.address)) {
      const seeds = await Promise.all([readKey(session.address, 0), readKey(session.address, 0, crossCheck)]);
      if (seeds.every(([, seed]) => setup.next.some((x) => same(x, seed)))) throw new WalletError('A restore of this wallet already finished. Reload to continue.');
    }
    // A device either provider reports counts: a lying RPC must not be able to
    // hide a thief's device and make us skip the reset.
    if ((await devicesAgreed(session.address)).length > 0) {
      const reset = [selfCall('resetDevices', [])];
      if (send) await submit(await prepare(session, reset, 'recovery', RESET_CALL_GAS, false, true), { kind: 'setup' }, send);
      else try {
        await submit(await prepare(session, reset, 'recovery', RESET_CALL_GAS, true), { kind: 'setup' });
      } catch (e) {
        const text = (e as Error).message;
        // Used this month, as both providers agree: pay from the account.
        if (text.startsWith('PAYMASTER')) {
          await submit(await prepare(session, reset, 'recovery', RESET_CALL_GAS), { kind: 'setup' });
        } else if (/busy today|refused just now|fees are too high/.test(text)) {
          // Free reset unavailable for now. If the account already holds the
          // fee, use it; never ask for more while a lost device may sweep it.
          try {
            await submit(await prepare(session, reset, 'recovery', RESET_CALL_GAS), { kind: 'setup' });
          } catch (e2) {
            if (/Not enough /.test((e2 as Error).message)) throw e;
            throw e2;
          }
        } else throw e;
      }
    }
    // New key material goes out only once both providers show no device left.
    if ((await devicesAgreed(session.address)).length > 0) throw new WalletError('A device is still on the account after the reset. Try again.');
    const next = await nextRecoveryKey(session);
    const slot = (await freeSlot(session.address)) ?? 1;
    // Reset again in the same operation: if the device list above came from a
    // lying RPC that hid a thief's device, this still removes it.
    const calls = [
      selfCall('resetDevices', []),
      selfCall('rotateKey', [next.root, next.pkSeed, RECOVERY_HEIGHT]),
      selfCall('addKey', [BigInt(slot), k.root, k.pkSeed, HEIGHT]),
    ];
    await submit(await prepare(session, calls, 'recovery', RESTORE_CALL_GAS, false, !!send), { kind: 'setup' }, send);
  } else {
    const slot = (await freeSlot(session.address)) ?? 1;
    await submit(await prepare(session, [selfCall('addKey', [BigInt(slot), k.root, k.pkSeed, HEIGHT])], 'recovery', undefined, false, !!send), { kind: 'setup' }, send);
  }
  // Everything landed: a provider blip now must not look like a failed setup.
  return (await sync(session).catch(() => {
    throw new WalletError('Setup went through. Reload to continue.');
  })).session;
}

/** The first recovery epoch after the current one whose seed was never installed. */
async function nextRecoveryKey(session: Session) {
  const { epoch } = session.setup!;
  const master = session.setup!.master!;
  for (let e = epoch + 1; e <= epoch + 32; e++) {
    const seed = bytesToHex(publicSeed(master, keyId(e, RECOVERY_HEIGHT)));
    const deployed = await deployedAgreed(session.address);
    if (deployed) {
      const used = await Promise.all(
        [publicClient, crossCheck].map((c) => c.readContract({ address: session.address, abi: accountAbi, functionName: 'usedSeeds', args: [seed] })),
      );
      if (used.some(Boolean)) continue;
    }
    const t = await tree(master, e, RECOVERY_HEIGHT);
    const k = pub(t.tree);
    t.tree.skSeed.fill(0);
    return k;
  }
  throw new WalletError('Could not find an unused recovery key');
}

export function prepareSend(session: Session, to: Address, value: bigint) {
  return prepare(session, [{ to, value }], 'device');
}

export function send(p: Prepared, to: Address, value: bigint) {
  return submit(p, { kind: 'send', to, value: value.toString() });
}

/** Remove another device, for example a lost phone. */
export async function removeDevice(session: Session, slot: number) {
  if (slot === session.slot || slot === 0) throw new WalletError('Can not remove this device or the recovery key');
  await submit(await prepare(session, [selfCall('removeKey', [BigInt(slot)])], 'device'), { kind: 'remove' });
}

/** Move this device to a fresh key tree. Signed by the current tree, so do it before it runs out. */
export async function rotate(session: Session): Promise<Session> {
  const gen = locks;
  const epoch = session.epoch + 1; // this device's secret is ours alone, so the next epoch is always unused
  const t = await tree(session.secret, epoch);
  const k = pub(t.tree);
  try {
    await submit(await prepare(session, [selfCall('rotateKey', [k.root, k.pkSeed, HEIGHT])], 'rotation'), { kind: 'rotate' });
    await update(session, (s) => ((s.epoch = epoch), (s.leaves = b64(t.leaves))));
  } catch (e) {
    // sync finds a rotation that did land and rebuilds this tree from the secret.
    throw (t.tree.skSeed.fill(0), e);
  }
  session.tree.skSeed.fill(0);
  // Locked while this ran: never hand back a live key to a locked app.
  if (locks !== gen) throw (t.tree.skSeed.fill(0), new WalletError('Your key was rotated, and the wallet locked meanwhile. Unlock to continue; do not rotate again.'));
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
  // The EntryPoint deposit only pays network fees, so it is not spendable balance.
  return { native, deposit };
}
