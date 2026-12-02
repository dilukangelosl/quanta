// Minimal ERC 4337 bundler for Quanta accounts, one instance per chain.
//
// No public bundler serves ApeChain yet, so the wallet ships its own. It speaks
// the standard bundler JSON RPC subset that viem uses, which means swapping in
// a third party bundler later is mostly a URL change (also add it to the CSP
// connect-src in public/_headers and the extension manifest).
//
// Trust model: the relayer fronts gas for handleOps and the EntryPoint refunds
// it from the account. It can delay or drop operations but can never move user
// funds, because every operation is authorised by one of the account's keys.
//
// ponytail: one operation per transaction and an in memory receipt cache.
// Batching and a persistent mempool are the upgrade path if volume grows.
import {
  parseEventLogs,
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
  fallback,
  concat,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionData,
  parseAbiParameters,
  slice,
  toFunctionSelector,
  http,
  keccak256,
  toHex,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { CHAINS, type Net } from '../src/chains.ts';
import {
  entryPoint07Abi,
  entryPoint07Address,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation,
} from 'viem/account-abstraction';
import { FACTORY, ACCOUNT_CODEHASH, PAYMASTER, RESCUE, accountAbi, accountAddress, factoryAbi, rescueAbi } from '../src/contracts.ts';

// Gas the relayer is willing to front per operation. Deploying an account costs
// about 1.75M gas and XMSS validation 200k to 280k depending on the digest. The
// account must hold limits times maxFeePerGas up front, so keep these tight.
const VERIFICATION_GAS_DEPLOYED = 350_000n;
const VERIFICATION_GAS_WITH_DEPLOY = 2_400_000n;
const MAX_CALL_GAS = 3_000_000n;
// Setup batches register a device and, on restore, rotate the recovery key
// and reset devices.
const UNDEPLOYED_CALL_GAS = 400_000n;
// Canonical Quanta signature: 32 * (6 + 67 + height), height at most 20.
const MAX_SIGNATURE_BYTES = 32 * (6 + 67 + 20);
const BAN_MS = 7 * 24 * 60 * 60_000;
const RESET_COOLDOWN_MS = 60 * 60_000; // after a recovery reset reverted on chain
const MAX_CALLDATA_BYTES = 8 * 1024;
/** Refused before anything was broadcast: the wallet may safely build a new operation. */
const NOT_SENT = -32500;
/** Log the gist of an error only: viem's full messages carry request bodies with signed operations. */
const short = (e: unknown) => String((e as { shortMessage?: string }).shortMessage ?? (e as Error).message ?? e).split('\n')[0].slice(0, 200);
// Room the handleOps transaction needs beyond the op's own limits: EntryPoint
// bookkeeping, the 63/64 rule and the refund. Without it an op that burns its
// whole call gas could run the outer transaction out of gas at our expense.
const TX_OVERHEAD = 200_000n;
const EXECUTE = toFunctionSelector('executeUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32)');
const CALLS = parseAbiParameters('(address target, uint256 value, bytes data)[]');
// Per client, inside the one Durable Object. The Worker applies a Cloudflare
// rate limit in front as well.
const RATE_LIMIT_PER_MINUTE = 60;

type RpcRequest = { id?: unknown; method?: string; params?: unknown[] };
type RpcOp = Record<string, Hex | Address | null | undefined>;

class RpcError extends Error {
  code: number;
  constructor(message: string, code = -32602) {
    super(message);
    this.code = code;
  }
}

/** Durable state: sponsorship records, budgets and the ban list. */
export interface RelayerStore {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
}

export function memoryStore(): RelayerStore {
  const m = new Map<string, unknown>();
  return { get: async (k) => m.get(k) as never, put: async (k, v) => void m.set(k, v) };
}

export function createRelayer(env: { RELAYER_PRIVATE_KEY?: string; APECHAIN_RPC_URL?: string }, store: RelayerStore = memoryStore(), net: Net = CHAINS[0]) {
  const key = env.RELAYER_PRIVATE_KEY;
  if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('RELAYER_PRIVATE_KEY is not set');
  const rpc = (net.id === CHAINS[0].id && env.APECHAIN_RPC_URL) || net.rpc;
  const chain = net.viem;
  /** About a week of blocks, and the most the relayer adds to the paymaster's deposit in a day. */
  const ESTABLISHED_BLOCKS = net.week;
  const PAYMASTER_DAILY_TOPUP = net.dailyTopUp;
  const transport = net.relayRpcs ? fallback(net.relayRpcs.map((u) => http(u))) : http(rpc);
  const publicClient = createPublicClient({ chain, transport });
  const wallet = createWalletClient({ chain, transport, account: privateKeyToAccount(key as Hex) });
  const receipts = new Map<Hex, Hex>();
  // One operation per account at a time, held until its transaction is mined,
  // so no operation can change state that another was simulated against.
  const inFlight = new Set<string>();

  let window = 0;
  const hits = new Map<string, number>();
  // Broadcasting goes through one queue, so the relayer key never races itself
  // for a transaction nonce. Behind a single Durable Object this holds across
  // the whole deployment. Validation and simulation happen before the queue,
  // so junk never occupies it, and its depth is capped.
  // ponytail: one broadcast at a time; shard by sender if volume ever needs it.
  const MAX_QUEUE = 16;
  let queued = 0;
  let queue: Promise<unknown> = Promise.resolve();
  /** The last transaction signed at each relayer nonce, so a burn never takes a nonce a later relay reused. */
  const signedAt = new Map<number, Hex>();
  const serial = <T>(fn: () => Promise<T>) => {
    if (queued >= MAX_QUEUE) throw new RpcError('relayer busy, try again shortly', NOT_SENT);
    queued++;
    const run = queue.then(fn, fn).finally(() => queued--);
    queue = run.catch(() => {});
    return run;
  };

  function limited(client: string) {
    const now = Math.floor(Date.now() / 60_000);
    if (now !== window) {
      window = now;
      hits.clear();
    }
    const n = (hits.get(client) ?? 0) + 1;
    hits.set(client, n);
    // An IPv6 /48 holds 65,536 /64s; give the whole block a shared budget too.
    const block = client.endsWith('::/64') ? client.split(':').slice(0, 3).join(':') + '::/48' : null;
    const m = block ? (hits.get(block) ?? 0) + 1 : 0;
    if (block) hits.set(block, m);
    return n > RATE_LIMIT_PER_MINUTE || m > RATE_LIMIT_PER_MINUTE * 8;
  }

  function parseOp(raw: unknown): UserOperation<'0.7'> {
    if (!raw || typeof raw !== 'object') throw new RpcError('missing user operation');
    const o = raw as RpcOp;
    const big = (k: string) => {
      const v = o[k];
      if (typeof v !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(v)) throw new RpcError(`bad ${k}`);
      return BigInt(v);
    };
    const hex = (k: string) => {
      const v = o[k] ?? '0x';
      if (typeof v !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(v)) throw new RpcError(`bad ${k}`);
      return v as Hex;
    };
    // The only paymaster accepted is QuantaPaymaster, which pays for recovery resets.
    if (o.paymaster && (typeof o.paymaster !== 'string' || o.paymaster.toLowerCase() !== PAYMASTER.toLowerCase())) {
      throw new RpcError('paymaster not supported');
    }
    if (o.factory !== undefined && o.factory !== null && typeof o.factory !== 'string') throw new RpcError('bad factory');
    const sender = o.sender;
    if (typeof sender !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(sender)) throw new RpcError('bad sender');
    const op = {
      sender: sender as Address,
      nonce: big('nonce'),
      factory: (o.factory || undefined) as Address | undefined,
      factoryData: o.factory ? hex('factoryData') : undefined,
      callData: hex('callData'),
      callGasLimit: big('callGasLimit'),
      verificationGasLimit: big('verificationGasLimit'),
      preVerificationGas: big('preVerificationGas'),
      maxFeePerGas: big('maxFeePerGas'),
      maxPriorityFeePerGas: big('maxPriorityFeePerGas'),
      signature: hex('signature'),
      ...(o.paymaster
        ? {
            paymaster: PAYMASTER as Address,
            paymasterVerificationGasLimit: big('paymasterVerificationGasLimit'),
            paymasterPostOpGasLimit: big('paymasterPostOpGasLimit'),
            paymasterData: hex('paymasterData'),
          }
        : {}),
    };
    if (
      op.paymaster &&
      (op.paymasterVerificationGasLimit! > 250_000n ||
        op.paymasterPostOpGasLimit! < 50_000n ||
        op.paymasterPostOpGasLimit! > 100_000n ||
        op.paymasterData !== '0x' ||
        op.maxPriorityFeePerGas !== 0n)
    ) {
      throw new RpcError('bad paymaster fields');
    }
    // Big call data only costs us; nothing a Quanta wallet sends comes close.
    if ((op.callData.length - 2) / 2 > MAX_CALLDATA_BYTES) throw new RpcError('call data too large');
    if ((op.signature.length - 2) / 2 > MAX_SIGNATURE_BYTES) throw new RpcError('signature too long');
    if (op.factory && op.factoryData === '0x') throw new RpcError('bad factoryData');
    if (op.maxFeePerGas >= 1n << 128n || op.maxPriorityFeePerGas >= 1n << 128n) throw new RpcError('bad fees');
    return op;
  }

  function checkEntryPoint(ep: unknown) {
    if (typeof ep !== 'string' || ep.toLowerCase() !== entryPoint07Address.toLowerCase()) {
      throw new RpcError('only EntryPoint v0.7 is supported');
    }
  }

  // Only genuine Quanta accounts are relayed. Their validation depends solely on
  // their own storage, which keeps simulation honest and griefing expensive.
  async function checkIsQuanta(op: UserOperation<'0.7'>) {
    const code = await publicClient.getCode({ address: op.sender });
    if (code && code !== '0x') {
      if (keccak256(code) !== ACCOUNT_CODEHASH) throw new RpcError('sender is not a Quanta account');
      if (op.factory) throw new RpcError('account already deployed');
      return true;
    }
    if (!op.factory || op.factory.toLowerCase() !== FACTORY.toLowerCase()) {
      throw new RpcError('undeployed sender must use the Quanta factory');
    }
    let decoded;
    try {
      decoded = decodeFunctionData({ abi: factoryAbi, data: op.factoryData! });
    } catch {
      throw new RpcError('bad factory call');
    }
    if (decoded.functionName !== 'createAccount') throw new RpcError('bad factory call');
    const [root, pkSeed, height] = decoded.args;
    if (accountAddress(root, pkSeed, height).toLowerCase() !== op.sender.toLowerCase()) {
      throw new RpcError('factory data does not match sender');
    }
    return false;
  }

  function preVerificationGas(op: UserOperation<'0.7'>) {
    // Calldata cost plus a flat buffer for the parent chain posting fee that
    // the EntryPoint cannot meter on an Orbit chain.
    const packed = toPackedUserOperation(op);
    const bytes =
      (packed.initCode.length + packed.callData.length + packed.signature.length + packed.paymasterAndData.length) / 2;
    return 100_000n + BigInt(Math.ceil(bytes)) * 16n;
  }

  async function estimate(op: UserOperation<'0.7'>) {
    const deployed = await checkIsQuanta(op);
    let callGasLimit = UNDEPLOYED_CALL_GAS;
    if (deployed) {
      // The EntryPoint runs executeUserOp(packedOp, hash); estimate exactly that call.
      const data = encodeFunctionData({
        abi: accountAbi,
        functionName: 'executeUserOp',
        args: [toPackedUserOperation(op), zeroHash],
      });
      // executeUserOp only runs for a key that already validated this op, which
      // an estimate skips. Raise the signing slot's nextLeaf for the estimate
      // only (keys is mapping slot 0; nextLeaf is the low 32 bits of word 2).
      const slot = BigInt(slice(op.signature, 0, 32));
      const word = toHex(BigInt(keccak256(encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], [slot, 0n]))) + 2n, { size: 32 });
      const current = BigInt((await publicClient.getStorageAt({ address: op.sender, slot: word })) ?? '0x0');
      const value = toHex((current & ~0xffffffffn) | 0xffffffffn, { size: 32 });
      const g = await publicClient.estimateGas({
        gas: MAX_CALL_GAS * 2n, // never let an estimate run more than this
        account: entryPoint07Address,
        to: op.sender,
        data,
        stateOverride: [{ address: op.sender, stateDiff: [{ slot: word, value }] }],
      });
      callGasLimit = (g * 13n) / 10n + 10_000n;
    }
    return {
      preVerificationGas: toHex(preVerificationGas(op)),
      verificationGasLimit: toHex(deployed ? VERIFICATION_GAS_DEPLOYED : VERIFICATION_GAS_WITH_DEPLOY),
      callGasLimit: toHex(callGasLimit),
    };
  }

  /** The one operation the relayer pays for: a recovery key removing every device. */
  function isRecoveryReset(op: UserOperation<'0.7'>) {
    const call = encodeFunctionData({ abi: accountAbi, functionName: 'resetDevices' });
    const expected = concat([EXECUTE, encodeAbiParameters(CALLS, [[{ target: op.sender, value: 0n, data: call }]])]);
    return BigInt(slice(op.signature, 0, 32)) === 0n && op.callData.toLowerCase() === expected.toLowerCase() && !op.factory;
    // QuantaPaymaster enforces the same on chain, plus one paid reset per account every 30 days.
  }

  // Storage word holding keys[slot] word `word` (keys is mapping slot 0).
  const keyWord = (slot: bigint, word: bigint) =>
    toHex(BigInt(keccak256(encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], [slot, 0n]))) + word, { size: 32 });
  // EntryPoint v0.7 storage: deposits is mapping slot 0, nonceSequenceNumber[sender][key] is slot 1.
  const nonceWord = (sender: Address, key: bigint) =>
    keccak256(
      encodeAbiParameters(
        [{ type: 'uint192' }, { type: 'bytes32' }],
        [key, keccak256(encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }], [sender, 1n]))],
      ),
    );
  const word = async (address: Address, slot: Hex) => toHex(BigInt((await publicClient.getStorageAt({ address, slot })) || '0x0'), { size: 32 });

  /**
   * Whether the account already existed about a week ago: one historical
   * code read (its recovery key is set when it is deployed). Cached once
   * true; any failure counts as young.
   */
  async function established(account: Address) {
    const k = `born:${account.toLowerCase()}`;
    if (await store.get<boolean>(k)) return true;
    try {
      const blockNumber = (await publicClient.getBlockNumber()) - ESTABLISHED_BLOCKS;
      const code = await publicClient.getCode({ address: account, blockNumber });
      if (!code || code === '0x') return false;
      await store.put(k, true);
      return true;
    } catch {
      return false;
    }
  }

  async function banned(...ids: string[]) {
    for (const id of ids) if (((await store.get<number>(`ban:${id}`)) ?? 0) > Date.now()) return true;
    return false;
  }

  // Broadcast through a transport that never retries: a resend after a timeout
  // could turn an accepted transaction into an error we would misreport.
  const sender = createPublicClient({ chain, transport: http(net.relayRpcs?.[0] ?? rpc, { retryCount: 0 }) });

  async function send(op: UserOperation<'0.7'>, client: string) {
    // Free checks first, so junk never costs an RPC call.
    if (op.verificationGasLimit > VERIFICATION_GAS_WITH_DEPLOY || op.callGasLimit > MAX_CALL_GAS) {
      throw new RpcError('gas limits too high');
    }
    if (op.preVerificationGas < preVerificationGas(op)) throw new RpcError('preVerificationGas too low');
    if (op.signature.length < 2 + 64 || op.nonce >> 64n !== BigInt(slice(op.signature, 0, 32))) {
      throw new RpcError('nonce key must equal the signing slot');
    }
    const reset = isRecoveryReset(op);
    if (op.paymaster && !reset) throw new RpcError('the paymaster only pays for recovery resets');
    // The paymaster pays preVerificationGas in full; never let it be padded.
    if (op.paymaster && op.preVerificationGas > preVerificationGas(op) + 10_000n) throw new RpcError('preVerificationGas too high');
    // Paid and self paid resets pause separately, so making one kind revert
    // (which takes moving the balance, or giving up every device) never
    // blocks the other.
    const resetKind = op.paymaster ? 'paid' : 'self';
    if (reset && ((await store.get<number>(`resetfail:${resetKind}:${op.sender.toLowerCase()}`)) ?? 0) > Date.now()) {
      throw new RpcError('a recent recovery reset for this account failed; try again in an hour', NOT_SENT);
    }
    const key = op.sender.toLowerCase();
    const slot = op.nonce >> 64n;
    // The recovery key has its own lock, so a thief's device operations can
    // not hold up a restore, and while a recovery operation is in flight the
    // account's devices are refused.
    const lock = slot === 0n ? `${key}:0` : key;
    if (inFlight.has(lock)) throw new RpcError('an operation for this account is already pending', NOT_SENT);
    if (slot !== 0n && inFlight.has(`${key}:0`)) throw new RpcError('a recovery is in progress for this account', NOT_SENT);

    try {
      const deployed = await checkIsQuanta(op);
      // Bans are per signing key and per client, never per account, and never
      // block a recovery reset: a thief must not be able to get the owner's
      // account refused.
      const signerSeed = deployed ? await word(op.sender, keyWord(slot, 1n)) : '0x';
      // Client bans never apply to the recovery key: someone sharing the
      // owner's address must not be able to block any step of a restore.
      if (!reset && (await banned(`${key}:${signerSeed}`, ...(slot === 0n ? [] : [client])))) throw new RpcError('rejected', NOT_SENT);

      const { baseFeePerGas } = await publicClient.getBlock();
      if (!baseFeePerGas || op.maxFeePerGas < baseFeePerGas) throw new RpcError('maxFeePerGas below base fee');
      // The top up covers the paid reset's prefund at its own fee cap; keep that
      // cap near the real price so nobody can inflate what the relayer fronts.
      if (op.paymaster && op.maxFeePerGas > (baseFeePerGas * 13n) / 10n) throw new RpcError('maxFeePerGas too high for a paid reset');

      const hash = getUserOperationHash({ chainId: chain.id, entryPointAddress: entryPoint07Address, entryPointVersion: '0.7', userOperation: op });
      const packed = toPackedUserOperation(op);
      // A paid reset goes through QuantaRescue, which first deposits whatever
      // the paymaster is short of this operation's prefund, in the same
      // transaction: draining the paymaster beforehand can not block it.
      let topUp = 0n;
      const prefund = op.paymaster
        ? (op.verificationGasLimit + op.callGasLimit + op.preVerificationGas + op.paymasterVerificationGasLimit! + op.paymasterPostOpGasLimit!) * op.maxFeePerGas
        : 0n;
      // The budget counts what the paymaster spends, not what QuantaRescue
      // tops up: provisionally the most this operation can cost at today's
      // base fee (a zero priority fee pays exactly the base fee), corrected
      // to the EntryPoint's actualGasCost once it lands.
      if (op.paymaster) {
        topUp = (op.verificationGasLimit + op.callGasLimit + op.preVerificationGas + op.paymasterVerificationGasLimit! + op.paymasterPostOpGasLimit!) * baseFeePerGas;
      }
      // QuantaRescue works out the paymaster's shortfall on chain and returns
      // the rest of the value, so the deposit never has to be pinned and
      // nobody can block a reset by nudging it.
      const value = op.paymaster ? prefund : 0n;
      const request = op.paymaster
        ? ({ address: RESCUE as Address, abi: rescueAbi, functionName: 'depositAndHandle', args: [PAYMASTER as Address, prefund, [packed], wallet.account.address], value } as const)
        : ({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'handleOps', args: [[packed], wallet.account.address] } as const);
      // The relayer pays the base fee at most twice over, whatever the op allows.
      const maxFeePerGas = op.maxFeePerGas > baseFeePerGas * 2n ? baseFeePerGas * 2n : op.maxFeePerGas;

      // Simulate before taking the account lock or queueing; junk never holds either.
      try {
        // Through QuantaRescue the EntryPoint's errors bubble up: decode them too.
        const abi = [...request.abi, ...entryPoint07Abi.filter((x) => x.type === 'error')];
        await publicClient.simulateContract({ ...request, abi, account: wallet.account } as never);
      } catch (e) {
        throw new RpcError(`simulation failed: ${revertReason(e)}`, -32500);
      }
      // The daily budget is checked here and charged only once the sequencer
      // accepts the transaction (below, inside the queue), so racing sends that
      // are dropped on their conditions never use it up.
      // Re-reads the total at charge time: a refund may have landed while the
      // send was in flight. Only storage calls between the read and the write.
      const chargeTopUp = async () => {
        const total = BigInt((await store.get<string>(`topup:${day}`)) ?? '0');
        await store.put(`topup:${day}`, (total + topUp).toString());
        await store.put(`topupacct:${day}:${key}`, 1);
        return topUp;
      };
      const day = Math.floor(Date.now() / 86_400_000);
      // Every paid reset counts, even one predicted to need nothing: the
      // deposit can drain before it lands and QuantaRescue then adds more.
      const budget = async () => {
        if (!op.paymaster) return;
        if (await store.get(`topupacct:${day}:${key}`)) throw new RpcError('recovery sponsorship for this account is used up for today; try again tomorrow', NOT_SENT);
        const spent = BigInt((await store.get<string>(`topup:${day}`)) ?? '0');
        // Never more than a quarter of what the relayer holds, so sponsorship
        // can not leave it unable to relay anything else.
        // Taken once a day: the cap must not shrink as the day's spending
        // lowers the float.
        let float = BigInt((await store.get<string>(`float:${day}`)) ?? '0');
        if (!float) {
          float = await publicClient.getBalance({ address: wallet.account.address });
          await store.put(`float:${day}`, float.toString());
        }
        const full = float / 4n < PAYMASTER_DAILY_TOPUP ? float / 4n : PAYMASTER_DAILY_TOPUP;
        // Accounts younger than a week may only use the first half of the
        // day's budget, so throwaway accounts can not use up what established
        // ones rely on.
        const cap = (await established(op.sender)) ? full : full / 2n;
        // Admit while anything is left: the provisional charge is the most the
        // operation can cost, well above what it usually does.
        if (spent >= cap) throw new RpcError('recovery sponsorship is used up for today; try again tomorrow', NOT_SENT);
        return spent;
      };
      await budget();

      // What the transaction stays valid for: the whole signing key (root,
      // seed, counter word) or, before deployment, the empty recovery slot, and
      // the lane's nonce, read at one block. Only the signing key itself (or
      // the recovery key) can change those, so nothing anyone else lands can
      // break the condition. Deposits are not pinned: QuantaRescue works out
      // the paymaster's shortfall on chain, so changes there do not matter,
      // and the account's own other lanes lowering its deposit is the same
      // accepted risk as moving its balance.
      const accountSlots = deployed ? [keyWord(slot, 0n), keyWord(slot, 1n), keyWord(slot, 2n)] : [keyWord(0n, 0n)];
      const pinNow = async () => {
        const blockNumber = await publicClient.getBlockNumber();
        const at = (address: Address, w: Hex) =>
          publicClient.getStorageAt({ address, slot: w, blockNumber }).then((v) => toHex(BigInt(v || '0x0'), { size: 32 }));
        const words = await Promise.all(accountSlots.map((w) => at(op.sender, w)));
        return {
          knownAccounts: {
            [op.sender]: Object.fromEntries(accountSlots.map((w, i) => [w, words[i]])),
            [entryPoint07Address]: { [nonceWord(op.sender, slot)]: await at(entryPoint07Address, nonceWord(op.sender, slot)) },
          },
        };
      };
      // Lock before reading what the condition pins: once quanta_busy can see
      // the lock, a change someone lands in reply is already in the pinned
      // values, so it can not break the send.
      if (inFlight.has(lock)) throw new RpcError('an operation for this account is already pending', NOT_SENT);
      if (slot !== 0n && inFlight.has(`${key}:0`)) throw new RpcError('a recovery is in progress for this account', NOT_SENT);
      inFlight.add(lock);
      const gasFloor =
        op.verificationGasLimit + (op.callGasLimit * 64n) / 63n + (op.paymasterVerificationGasLimit ?? 0n) + (op.paymasterPostOpGasLimit ?? 0n) + TX_OVERHEAD;

      let txHash: Hex | undefined;
      let charged: bigint | undefined;
      let sent = false;
      let txNonce: number | undefined;
      try {
        await serial(async () => {
          // Someone can break the condition by landing a change (a 1 wei
          // deposit, say). The signed operation does not depend on any of it,
          // so pin afresh and send the same operation again, a few times.
          for (let attempt = 0; ; attempt++) {
            const condition = await pinNow();
            const data = encodeFunctionData(request as never);
            let prepared;
            try {
              // Estimates gas again inside the queue, which catches state that
              // changed since the simulation before anything is signed.
              prepared = (await wallet.prepareTransactionRequest({ to: request.address, data, value, maxFeePerGas, maxPriorityFeePerGas: 0n } as never)) as { gas: bigint };
            } catch (e) {
              console.error('prepare', short(e), String((e as { details?: string }).details ?? '').slice(0, 200));
              throw new RpcError('account state changed, try again', -32500);
            }
            if (prepared.gas < gasFloor) prepared.gas = gasFloor;
            const spent = await budget();
            const raw = await wallet.signTransaction(prepared as never);
            txNonce = (prepared as { nonce?: number }).nonce;
            const prevSigned = txNonce === undefined ? undefined : signedAt.get(txNonce);
            // A definite refusal never used this nonce: hand it back to whoever had it.
            const unclaim = () => txNonce !== undefined && (prevSigned ? signedAt.set(txNonce, prevSigned) : signedAt.delete(txNonce));
            if (txNonce !== undefined) {
              signedAt.set(txNonce, keccak256(raw));
              if (signedAt.size > 256) signedAt.delete(signedAt.keys().next().value!);
            }
            txHash = keccak256(raw);
            try {
              await sender.request({ method: 'eth_sendRawTransactionConditional', params: [raw, condition] } as never);
            } catch (e) {
              console.error(short(e));
              // A rejected condition is a definite no; anything else might still
              // have been accepted, so say so rather than inviting a retry.
              const code = (e as { code?: number; cause?: { code?: number } }).code ?? (e as { cause?: { code?: number } }).cause?.code;
              const text = String((e as Error).message);
              if ((code === -32003 || /condition not met/i.test(text)) && attempt < 2) {
                unclaim();
                continue;
              }
              // Definite rejections: the transaction can not be in the pool.
              if (/insufficient funds/i.test(text)) throw (unclaim(), new RpcError('relayer is out of funds, try again later', NOT_SENT));
              const status = (e as { status?: number; cause?: { status?: number } }).status ?? (e as { cause?: { status?: number } }).cause?.status;
              if (
                code === -32003 ||
                (status !== undefined && status >= 400 && status < 500 && status !== 408) ||
                /condition not met|max fee per gas less than block base fee|intrinsic gas too low|exceeds the configured cap|tx fee/i.test(text)
              ) {
                throw (unclaim(), new RpcError('account state changed, try again', -32500));
              }
              // Might have been accepted: charge the budget as if it was. A
              // storage error here must not turn an unclear send into a refusal.
              if (spent !== undefined) charged = await chargeTopUp().catch(() => undefined);
              throw new RpcError('submitted, outcome not yet known', -32001);
            }
            sent = true;
            if (spent !== undefined) charged = await chargeTopUp();
            return;
          }
        });
      } catch (e) {
        if (sent && !(e instanceof RpcError)) {
          // Broadcast, then a storage error: still settle it, and say it may have been sent.
          settle(120_000);
          throw new RpcError('submitted, outcome not yet known', -32001);
        }
        if (!(e instanceof RpcError) || e.code !== -32001 || !txHash) {
          inFlight.delete(lock);
          throw e;
        }
        // Unclear: keep the account locked until the transaction settles or
        // times out, and settle it like any other.
        settle(120_000);
        throw e;
      }

      receipts.set(hash, txHash!);
      if (receipts.size > 1000) receipts.delete(receipts.keys().next().value!);
      settle();
      return hash;

      /** Wait for the receipt until the deadline, riding out passing RPC errors. */
      async function receipt(timeout: number) {
        const deadline = Date.now() + timeout;
        for (;;) {
          const left = deadline - Date.now();
          if (left <= 0) throw new Error('timeout');
          try {
            return await publicClient.waitForTransactionReceipt({ hash: txHash!, timeout: left });
          } catch (e) {
            if ((e as Error).name === 'WaitForTransactionReceiptTimeoutError') throw e;
            await new Promise((r) => setTimeout(r, 5000));
          }
        }
      }

      function settle(timeout = 180_000) {
        receipt(timeout)
          .then(async (r) => {
            // A receipt for a transaction that replaced ours is not ours.
            if (r.transactionHash.toLowerCase() !== txHash!.toLowerCase()) throw new Error('replaced');
            // The owner's recovery reset landed: lift a client ban this same
            // account's thief provoked on their network, and no other.
            if (r.status === 'success' && reset && (await store.get<string>(`banby:${client}`)) === key) await store.put(`ban:${client}`, 0);
            // Paid reset landed: book what the paymaster really paid, from this
            // operation's own EntryPoint event.
            if (r.status === 'success' && op.paymaster && charged !== undefined) {
              const ev = parseEventLogs({ abi: entryPoint07Abi, eventName: 'UserOperationEvent', logs: r.logs }).find(
                (l) => l.address.toLowerCase() === entryPoint07Address.toLowerCase() && l.args.userOpHash === hash,
              );
              const paid = ev ? (ev.args.actualGasCost < prefund ? ev.args.actualGasCost : prefund) : charged;
              if (paid !== charged) {
                const total = BigInt((await store.get<string>(`topup:${day}`)) ?? '0') + paid - charged;
                await store.put(`topup:${day}`, (total > 0n ? total : 0n).toString());
              }
            }
            // A relayed transaction that reverted cost us gas: refuse that signing
            // key and that client for a week (recovery resets excepted).
            if (r.status !== 'success') {
              // A reverted QuantaRescue call returned its value: give the budget back.
              await refund();
              if (reset) {
                // Never ban anyone for a reset: a thief racing the owner can make
                // it revert, and the owner's restore must still go through.
                await store.put(`resetfail:${resetKind}:${key}`, Date.now() + RESET_COOLDOWN_MS);
              } else {
                await store.put(`ban:${key}:${signerSeed}`, Date.now() + BAN_MS);
                if (slot !== 0n) {
                  await store.put(`ban:${client}`, Date.now() + BAN_MS);
                  await store.put(`banby:${client}`, key);
                }
              }
            }
          })
          .catch(async () => {
            // No receipt in time. Decide from chain state, at one block, never
            // from a failed lookup: if the relayer has used this transaction's
            // nonce and the operation's own nonce is still unused, ours did not
            // run and never will. Only then undo its charge. Any read error
            // leaves the charge in place.
            if (txNonce === undefined || charged === undefined) return;
            // Still at that nonce (nothing else sent since): use it up with an
            // empty transfer, so the unclear transaction can never land later
            // and the check below can decide.
            const at = txNonce;
            if ((await publicClient.getTransactionCount({ address: wallet.account.address })) === at) {
              await Promise.resolve()
                .then(() =>
                  serial(async () => {
                    // A later relay signed at this nonce owns it now: let its own settle decide.
                    if (signedAt.get(at) !== txHash) return;
                    if ((await publicClient.getTransactionCount({ address: wallet.account.address, blockTag: 'pending' })) !== at) return;
                    signedAt.set(at, '0x');
                    // Signed here and sent once without retries, like every relay.
                    const req = await wallet.prepareTransactionRequest({ to: wallet.account.address, value: 0n, nonce: at });
                    const raw = await wallet.signTransaction(req as never);
                    await sender.request({ method: 'eth_sendRawTransaction', params: [raw] });
                  }),
                )
                .catch(() => undefined);
            }
            // Burned, or a later relay owns the nonce: either way wait (outside
            // the queue, bounded) for the nonce to be used before deciding.
            // Bounded by the clock, with quick single reads, so a hanging RPC can
            // not hold this account's lock for long.
            const quick = <T,>(p: Promise<T>) => Promise.race([p, new Promise<never>((_, no) => setTimeout(() => no(new Error('slow')), 5000))]);
            for (const end = Date.now() + 120_000; Date.now() < end; ) {
              if ((await quick(sender.getTransactionCount({ address: wallet.account.address })).catch(() => at)) > at) break;
              await new Promise((r) => setTimeout(r, 5000));
            }
            const blockNumber = await publicClient.getBlockNumber();
            const [n, opNonce] = await Promise.all([
              publicClient.getTransactionCount({ address: wallet.account.address, blockNumber }),
              publicClient.readContract({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'getNonce', args: [op.sender, op.nonce >> 64n], blockNumber }),
            ]);
            if (n > txNonce && opNonce === op.nonce) await refund();
          })
          .catch(() => {})
          .finally(() => inFlight.delete(lock));
      }

      async function refund() {
        if (charged === undefined) return;
        const amount = charged;
        charged = undefined; // first, so a failed write can never refund twice
        const spent = BigInt((await store.get<string>(`topup:${day}`)) ?? '0');
        await store.put(`topup:${day}`, (spent > amount ? spent - amount : 0n).toString());
        await store.put(`topupacct:${day}:${key}`, 0);
      }
    } catch (e) {
      if (e instanceof RpcError) throw e;
      console.error(short(e)); // details stay in the logs, never in the reply
      throw new RpcError('relayer could not submit, try again shortly', -32000);
    }
  }

  async function receipt(hash: unknown) {
    if (typeof hash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(hash)) throw new RpcError('bad hash');
    const latest = await publicClient.getBlockNumber();
    const logs = await publicClient.getContractEvents({
      address: entryPoint07Address,
      abi: entryPoint07Abi,
      eventName: 'UserOperationEvent',
      args: { userOpHash: hash as Hex },
      fromBlock: latest > (net.relayLogRange ?? net.lookback / 100n) ? latest - (net.relayLogRange ?? net.lookback / 100n) : 0n,
    });
    const txHash = logs[0]?.transactionHash ?? receipts.get(hash as Hex);
    if (!txHash) return null;
    const r = await publicClient.getTransactionReceipt({ hash: txHash }).catch(() => null);
    if (!r) return null;
    // A bundle that reverted on chain emits no event; report it as failed
    // instead of leaving the client waiting forever.
    const ev = logs[0]?.args ?? {};
    return {
      userOpHash: hash,
      entryPoint: entryPoint07Address,
      sender: ev.sender ?? null,
      nonce: ev.nonce === undefined ? null : toHex(ev.nonce),
      paymaster: ev.paymaster ?? null,
      actualGasCost: toHex(ev.actualGasCost ?? 0n),
      actualGasUsed: toHex(ev.actualGasUsed ?? 0n),
      success: ev.success === true,
      logs: [],
      receipt: {
        ...r,
        blockNumber: toHex(r.blockNumber),
        gasUsed: toHex(r.gasUsed),
        cumulativeGasUsed: toHex(r.cumulativeGasUsed),
        effectiveGasPrice: toHex(r.effectiveGasPrice),
        transactionIndex: toHex(r.transactionIndex),
        status: r.status === 'success' ? '0x1' : '0x0',
        logs: [],
      },
    };
  }

  // Surface the EntryPoint's FailedOp reason (e.g. "AA23 reverted"); anything
  // else is logged and reported generically so RPC details do not leak.
  function revertReason(e: unknown) {
    if (e instanceof BaseError) {
      const r = e.walk((x) => x instanceof ContractFunctionRevertedError);
      if (r instanceof ContractFunctionRevertedError && r.data) {
        return `${r.data.errorName}(${(r.data.args ?? []).map(String).join(', ')})`;
      }
    }
    console.error(short(e), String((e as { details?: string }).details ?? '').slice(0, 200));
    return 'reverted';
  }

  /** @param client caller identity for rate limiting, usually the IP address. */
  return async function handle(body: RpcRequest, client = 'local') {
    const id = body?.id ?? null;
    if (limited(client)) return { jsonrpc: '2.0', id, error: { code: -32005, message: 'rate limited' } };
    try {
      const p = Array.isArray(body?.params) ? body.params : [];
      let result: unknown;
      switch (body?.method) {
        case 'eth_chainId':
          result = toHex(chain.id);
          break;
        case 'eth_supportedEntryPoints':
          result = [entryPoint07Address];
          break;
        case 'eth_estimateUserOperationGas':
          checkEntryPoint(p[1]);
          result = await estimate(parseOp(p[0]));
          break;
        case 'eth_sendUserOperation':
          checkEntryPoint(p[1]);
          result = await send(parseOp(p[0]), client);
          break;
        case 'quanta_busy':
          // Lets a wallet wait for this account's previous operation to settle
          // before it signs the next one, instead of having a signature refused.
          if (typeof p[0] !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(p[0])) throw new RpcError('bad address');
          // Optional second parameter: the nonce lane (0 is the recovery key's lock).
          // A device lane is also busy while a recovery operation is in flight.
          result = inFlight.has(`${p[0].toLowerCase()}:0`) || (!(p[1] !== undefined && p[1] !== '' && Number(p[1]) === 0) && inFlight.has(p[0].toLowerCase()));
          break;
        case 'eth_getUserOperationReceipt':
          result = await receipt(p[0]);
          break;
        default:
          throw new RpcError(`method ${String(body?.method)} not supported`, -32601);
      }
      return { jsonrpc: '2.0', id, result };
    } catch (e) {
      const code = e instanceof RpcError ? e.code : -32603;
      const message = e instanceof RpcError ? e.message : 'internal error';
      if (!(e instanceof RpcError)) console.error(short(e));
      return { jsonrpc: '2.0', id, error: { code, message } };
    }
  };
}
