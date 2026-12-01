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
  decodeFunctionData,
  encodeFunctionData,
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
import { FACTORY, ACCOUNT_CODEHASH, accountAbi, accountAddress, factoryAbi } from '../src/contracts.ts';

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

export function createRelayer(env: { RELAYER_PRIVATE_KEY?: string; APECHAIN_RPC_URL?: string }) {
  const key = env.RELAYER_PRIVATE_KEY;
  if (!key || !/^0x[0-9a-fA-F]{64}$/.test(key)) throw new Error('RELAYER_PRIVATE_KEY is not set');
  const transport = http(env.APECHAIN_RPC_URL || apeChain.rpcUrls.default.http[0]);
  const publicClient = createPublicClient({ chain: apeChain, transport });
  const wallet = createWalletClient({ chain: apeChain, transport, account: privateKeyToAccount(key as Hex) });
  const receipts = new Map<Hex, Hex>();
  // One pending operation per account and nonce lane (one lane per key slot),
  // so different devices of one account never block each other.
  const inFlight = new Set<string>();
  const lane = (op: UserOperation<'0.7'>) => `${op.sender.toLowerCase()}:${op.nonce >> 64n}`;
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
      const g = await publicClient.estimateGas({ account: entryPoint07Address, to: op.sender, data });
      callGasLimit = (g * 13n) / 10n + 10_000n;
    }
    return {
      preVerificationGas: toHex(preVerificationGas(op)),
      verificationGasLimit: toHex(deployed ? VERIFICATION_GAS_DEPLOYED : VERIFICATION_GAS_WITH_DEPLOY),
      callGasLimit: toHex(callGasLimit),
    };
  }

  async function send(op: UserOperation<'0.7'>) {
    // Free checks first, so junk never costs an RPC call.
    if (op.verificationGasLimit > VERIFICATION_GAS_WITH_DEPLOY || op.callGasLimit > MAX_CALL_GAS) {
      throw new RpcError('gas limits too high');
    }
    if (op.preVerificationGas < preVerificationGas(op)) throw new RpcError('preVerificationGas too low');
    const key = lane(op);
    if (inFlight.has(key)) throw new RpcError('an operation for this account is already pending', -32000);
    inFlight.add(key);
    let sent = false;
    try {
      await checkIsQuanta(op);
      const { baseFeePerGas } = await publicClient.getBlock();
      if (baseFeePerGas && op.maxFeePerGas < baseFeePerGas) throw new RpcError('maxFeePerGas below base fee');

      const hash = getUserOperationHash({
        chainId: apeChain.id,
        entryPointAddress: entryPoint07Address,
        entryPointVersion: '0.7',
        userOperation: op,
      });
      const request = {
        address: entryPoint07Address,
        abi: entryPoint07Abi,
        functionName: 'handleOps',
        args: [[toPackedUserOperation(op)], wallet.account.address],
      } as const;
      // Simulate before queueing; a revert here costs the relayer nothing.
      try {
        await publicClient.simulateContract({ ...request, account: wallet.account });
      } catch (e) {
        throw new RpcError(`simulation failed: ${revertReason(e)}`, -32500);
      }
      // writeContract estimates gas again inside the queue, which catches state
      // that changed since the simulation before anything is broadcast.
      const tx = await serial(() => wallet.writeContract({ ...request, maxFeePerGas: op.maxFeePerGas, maxPriorityFeePerGas: 0n }));
      sent = true;
      receipts.set(hash, tx);
      publicClient
        .waitForTransactionReceipt({ hash: tx })
        .catch(() => {})
        .finally(() => inFlight.delete(key));
      return hash;
    } catch (e) {
      if (e instanceof RpcError) throw e;
      console.error(e); // details stay in the logs, never in the reply
      throw new RpcError('relayer could not submit, try again shortly', -32000);
    } finally {
      if (!sent) inFlight.delete(key);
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
          result = await send(parseOp(p[0]));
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
