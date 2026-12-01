// Minimal ERC 4337 bundler for Quanta accounts on ApeChain.
//
// No public bundler serves ApeChain yet, so the wallet ships its own. It speaks
// the standard bundler JSON RPC subset that viem uses, which means swapping in
// a third party bundler later is mostly a URL change (also add it to the CSP
// connect-src in vercel.json).
//
// Trust model: the relayer fronts gas for handleOps and the EntryPoint refunds
// it from the account. It can delay or drop operations but can never move user
// funds, because every operation is authorised by the account's XMSS key.
//
// ponytail: one operation per transaction and an in memory receipt cache.
// Batching and a persistent mempool are the upgrade path if volume grows.
import {
  BaseError,
  ContractFunctionRevertedError,
  createPublicClient,
  createWalletClient,
  decodeFunctionData,
  http,
  keccak256,
  toHex,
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
import { FACTORY, ACCOUNT_CODEHASH, factoryAbi } from '../src/contracts.ts';

// Gas the relayer is willing to front per operation. Deploying an account costs
// about 1.3M gas and XMSS validation 190k to 260k depending on the digest. The
// account must hold limits times maxFeePerGas up front, so keep these tight.
const VERIFICATION_GAS_DEPLOYED = 350_000n;
const VERIFICATION_GAS_WITH_DEPLOY = 1_700_000n;
const MAX_CALL_GAS = 3_000_000n;
const UNDEPLOYED_CALL_GAS = 200_000n;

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
  const inFlight = new Set<Address>();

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
    const sender = o.sender;
    if (typeof sender !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(sender)) throw new RpcError('bad sender');
    return {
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
    const { functionName, args } = decodeFunctionData({ abi: factoryAbi, data: op.factoryData! });
    if (functionName !== 'createAccount') throw new RpcError('bad factory call');
    const predicted = await publicClient.readContract({
      address: FACTORY,
      abi: factoryAbi,
      functionName: 'getAddress',
      args,
    });
    if (predicted.toLowerCase() !== op.sender.toLowerCase()) throw new RpcError('factory data does not match sender');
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
      const g = await publicClient.estimateGas({ account: entryPoint07Address, to: op.sender, data: op.callData });
      callGasLimit = (g * 13n) / 10n + 10_000n;
    }
    return {
      preVerificationGas: toHex(preVerificationGas(op)),
      verificationGasLimit: toHex(deployed ? VERIFICATION_GAS_DEPLOYED : VERIFICATION_GAS_WITH_DEPLOY),
      callGasLimit: toHex(callGasLimit),
    };
  }

  async function send(op: UserOperation<'0.7'>) {
    await checkIsQuanta(op);
    if (op.verificationGasLimit > VERIFICATION_GAS_WITH_DEPLOY || op.callGasLimit > MAX_CALL_GAS) {
      throw new RpcError('gas limits too high');
    }
    if (op.preVerificationGas < preVerificationGas(op)) throw new RpcError('preVerificationGas too low');
    const { baseFeePerGas } = await publicClient.getBlock();
    if (baseFeePerGas && op.maxFeePerGas < baseFeePerGas) throw new RpcError('maxFeePerGas below base fee');
    if (inFlight.has(op.sender)) throw new RpcError('an operation for this account is already pending', -32000);

    const hash = getUserOperationHash({
      chainId: apeChain.id,
      entryPointAddress: entryPoint07Address,
      entryPointVersion: '0.7',
      userOperation: op,
    });
    inFlight.add(op.sender);
    try {
      const request = {
        address: entryPoint07Address,
        abi: entryPoint07Abi,
        functionName: 'handleOps',
        args: [[toPackedUserOperation(op)], wallet.account.address],
      } as const;
      // Simulate right before sending; a revert here costs the relayer nothing.
      await publicClient.simulateContract({ ...request, account: wallet.account });
      const tx = await wallet.writeContract({ ...request, maxFeePerGas: op.maxFeePerGas, maxPriorityFeePerGas: 0n });
      receipts.set(hash, tx);
      publicClient
        .waitForTransactionReceipt({ hash: tx })
        .catch(() => {})
        .finally(() => inFlight.delete(op.sender));
      return hash;
    } catch (e) {
      inFlight.delete(op.sender);
      throw new RpcError(`simulation failed: ${revertReason(e)}`, -32500);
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
    let txHash = logs[0]?.transactionHash ?? receipts.get(hash as Hex);
    if (!txHash) return null;
    const r = await publicClient.getTransactionReceipt({ hash: txHash }).catch(() => null);
    if (!r) return null;
    const ev = logs[0]?.args;
    if (!ev) return null;
    txHash = r.transactionHash;
    return {
      userOpHash: hash,
      entryPoint: entryPoint07Address,
      sender: ev.sender,
      nonce: toHex(ev.nonce!),
      paymaster: ev.paymaster,
      actualGasCost: toHex(ev.actualGasCost!),
      actualGasUsed: toHex(ev.actualGasUsed!),
      success: ev.success,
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

  // Surface the EntryPoint's FailedOp reason (e.g. "AA23 reverted") instead of a generic revert.
  function revertReason(e: unknown) {
    if (e instanceof BaseError) {
      const r = e.walk((x) => x instanceof ContractFunctionRevertedError);
      if (r instanceof ContractFunctionRevertedError && r.data) {
        return `${r.data.errorName}(${(r.data.args ?? []).map(String).join(', ')})`;
      }
      return e.shortMessage;
    }
    return String(e);
  }

  return async function handle(body: RpcRequest) {
    const id = body?.id ?? null;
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
