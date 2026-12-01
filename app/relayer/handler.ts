// Minimal ERC 4337 bundler for Quanta accounts on ApeChain.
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
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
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
import { apeChain } from 'viem/chains';
import {
  entryPoint07Abi,
  entryPoint07Address,
  getUserOperationHash,
  toPackedUserOperation,
  type UserOperation,
} from 'viem/account-abstraction';
import { FACTORY, ACCOUNT_CODEHASH, RESCUE, accountAbi, accountAddress, factoryAbi, rescueAbi } from '../src/contracts.ts';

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
// Funded recovery resets: at most one per account per day, at most 0.5 APE each.
const SPONSOR_EVERY_MS = 30 * 24 * 60 * 60_000; // once per account per 30 days
const SPONSOR_DAILY_BUDGET = 1_000_000_000_000_000_000n; // 1 APE a day across all accounts
const SPONSOR_VGL = 400_000n;
const SPONSOR_CGL = 500_000n; // the wallet's fixed worst case for resetDevices
const BAN_MS = 7 * 24 * 60 * 60_000;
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

export function createRelayer(env: { RELAYER_PRIVATE_KEY?: string; APECHAIN_RPC_URL?: string }, store: RelayerStore = memoryStore()) {
  const key = env.RELAYER_PRIVATE_KEY;
  if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('RELAYER_PRIVATE_KEY is not set');
  const transport = http(env.APECHAIN_RPC_URL || apeChain.rpcUrls.default.http[0]);
  const publicClient = createPublicClient({ chain: apeChain, transport });
  const wallet = createWalletClient({ chain: apeChain, transport, account: privateKeyToAccount(key as Hex) });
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
  const serial = <T>(fn: () => Promise<T>) => {
    if (queued >= MAX_QUEUE) throw new RpcError('relayer busy, try again shortly', -32000);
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
    return n > RATE_LIMIT_PER_MINUTE;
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
    if (o.paymaster) throw new RpcError('paymasters are not supported');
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
    };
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
  }

  // Storage word holding keys[slot].nextLeaf (keys is mapping slot 0, word 2 of the struct).
  const keyWord = (slot: bigint, word: bigint) =>
    toHex(BigInt(keccak256(encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }], [slot, 0n]))) + word, { size: 32 });

  async function banned(...ids: string[]) {
    for (const id of ids) if (((await store.get<number>(`ban:${id}`)) ?? 0) > Date.now()) return true;
    return false;
  }

  /** Can the relayer fund this recovery reset? Tight gas fields, a device to remove, and budget left. */
  async function sponsorValue(op: UserOperation<'0.7'>, baseFee: bigint) {
    const key = op.sender.toLowerCase();
    if (Date.now() - ((await store.get<number>(`sponsored:${key}`)) ?? 0) < SPONSOR_EVERY_MS) {
      throw new RpcError('this account already had a funded recovery recently', -32000);
    }
    // Fixed, tight fields. Whatever the reset does not use stays in the
    // account's deposit; with one funded reset per account per 30 days, a
    // device required and a daily budget, farming that costs more than it pays.
    if (
      op.verificationGasLimit > SPONSOR_VGL ||
      op.callGasLimit !== SPONSOR_CGL ||
      op.preVerificationGas > preVerificationGas(op) + 10_000n ||
      op.maxFeePerGas > (baseFee * 13n) / 10n
    ) {
      throw new RpcError('gas fields not allowed for a funded recovery');
    }
    const slots = await Promise.all(
      Array.from({ length: 15 }, (_, i) =>
        publicClient.readContract({ address: op.sender, abi: accountAbi, functionName: 'keys', args: [BigInt(i + 1)] }),
      ),
    );
    if (!slots.some(([root]) => BigInt(root) !== 0n)) throw new RpcError('nothing to reset');
    const value = (op.verificationGasLimit + op.callGasLimit + op.preVerificationGas) * op.maxFeePerGas;
    const day = Math.floor(Date.now() / 86_400_000);
    const spent = BigInt((await store.get<string>(`budget:${day}`)) ?? '0');
    if (spent + value > SPONSOR_DAILY_BUDGET) throw new RpcError('funded recoveries are paused for today, try tomorrow', -32000);
    return { value, day, spent };
  }

  async function send(op: UserOperation<'0.7'>, client: string) {
    // Free checks first, so junk never costs an RPC call.
    if (op.verificationGasLimit > VERIFICATION_GAS_WITH_DEPLOY || op.callGasLimit > MAX_CALL_GAS) {
      throw new RpcError('gas limits too high');
    }
    if (op.preVerificationGas < preVerificationGas(op)) throw new RpcError('preVerificationGas too low');
    if (op.signature.length < 2 + 64 || op.nonce >> 64n !== BigInt(slice(op.signature, 0, 32))) {
      throw new RpcError('nonce key must equal the signing slot');
    }
    const key = op.sender.toLowerCase();
    if (inFlight.has(key)) throw new RpcError('an operation for this account is already pending', -32000);
    if (await banned(key, client)) throw new RpcError('rejected', -32000);

    try {
      const deployed = await checkIsQuanta(op);
      const { baseFeePerGas } = await publicClient.getBlock();
      if (!baseFeePerGas || op.maxFeePerGas < baseFeePerGas) throw new RpcError('maxFeePerGas below base fee');

      const hash = getUserOperationHash({ chainId: apeChain.id, entryPointAddress: entryPoint07Address, entryPointVersion: '0.7', userOperation: op });
      const ops = [toPackedUserOperation(op)];
      // The relayer pays the base fee at most twice over, whatever the op allows.
      const maxFeePerGas = op.maxFeePerGas > baseFeePerGas * 2n ? baseFeePerGas * 2n : op.maxFeePerGas;

      // A recovery reset is funded atomically through QuantaRescue, so a thief
      // holding a device can not drain the account to stop it paying its fee.
      const sponsor = isRecoveryReset(op) ? await sponsorValue(op, baseFeePerGas) : null;
      const request = sponsor
        ? ({ address: RESCUE, abi: rescueAbi, functionName: 'depositAndHandle', args: [ops, wallet.account.address], value: sponsor.value } as const)
        : ({ address: entryPoint07Address, abi: entryPoint07Abi, functionName: 'handleOps', args: [ops, wallet.account.address] } as const);

      // Simulate before taking the account lock or queueing; junk never holds either.
      try {
        await publicClient.simulateContract({ ...request, account: wallet.account } as never);
      } catch (e) {
        throw new RpcError(`simulation failed: ${revertReason(e)}`, -32500);
      }

      // The transaction is only valid while the signing slot's counter (or, for
      // a first operation, the empty recovery slot) is what we simulated
      // against. If someone else lands this op or a conflicting one first, the
      // sequencer drops ours without charging gas.
      const slot = op.nonce >> 64n;
      const word = deployed ? keyWord(slot, 2n) : keyWord(0n, 0n);
      const current = (await publicClient.getStorageAt({ address: op.sender, slot: word })) ?? '0x';
      const condition = { knownAccounts: { [op.sender]: { [word]: toHex(BigInt(current === '0x' ? 0 : current), { size: 32 }) } } };

      if (inFlight.has(key)) throw new RpcError('an operation for this account is already pending', -32000);
      inFlight.add(key);
      let tx: Hex;
      try {
        tx = await serial(async () => {
          const data = encodeFunctionData(request as never);
          let prepared;
          try {
            // Estimates gas again inside the queue, which catches state that
            // changed since the simulation before anything is signed.
            prepared = await wallet.prepareTransactionRequest({
              to: request.address,
              data,
              value: sponsor?.value ?? 0n,
              maxFeePerGas,
              maxPriorityFeePerGas: 0n,
            } as never);
          } catch {
            throw new RpcError('account state changed, try again', -32500);
          }
          const raw = await wallet.signTransaction(prepared as never);
          try {
            return (await publicClient.request({ method: 'eth_sendRawTransactionConditional', params: [raw, condition] } as never)) as Hex;
          } catch (e) {
            console.error(e);
            throw new RpcError('account state changed, try again', -32500);
          }
        });
      } catch (e) {
        inFlight.delete(key);
        throw e;
      }

      if (sponsor) {
        await store.put(`sponsored:${key}`, Date.now());
        await store.put(`budget:${sponsor.day}`, (sponsor.spent + sponsor.value).toString());
      }
      receipts.set(hash, tx);
      if (receipts.size > 1000) receipts.delete(receipts.keys().next().value!);
      publicClient
        .waitForTransactionReceipt({ hash: tx })
        .then(async (r) => {
          // A relayed transaction that reverted cost us gas: refuse this account
          // and client for a week.
          if (r.status !== 'success') {
            await store.put(`ban:${key}`, Date.now() + BAN_MS);
            await store.put(`ban:${client}`, Date.now() + BAN_MS);
          }
        })
        .catch(() => {})
        .finally(() => inFlight.delete(key));
      return hash;
    } catch (e) {
      if (e instanceof RpcError) throw e;
      console.error(e); // details stay in the logs, never in the reply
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
      fromBlock: latest > 5_000n ? latest - 5_000n : 0n,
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
    console.error(e);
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
          result = toHex(apeChain.id);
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
      if (!(e instanceof RpcError)) console.error(e);
      return { jsonrpc: '2.0', id, error: { code, message } };
    }
  };
}
