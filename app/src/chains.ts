import { defineChain, type Chain } from 'viem';
import { apeChain } from 'viem/chains';

/** A network Quanta runs on. The contracts sit at the same addresses on every one (CREATE2). */
export interface Net {
  id: number;
  name: string;
  symbol: string;
  viem: Chain;
  /** Primary provider, and an independent one consulted before anything irreversible. */
  rpc: string;
  cross: string;
  explorer: string;
  explorerName: string;
  /**
   * Which share of the shared first recovery key this chain signs with. The
   * first recovery key is the same on every chain (it fixes the address), so
   * each chain gets its own fixed range of its leaves and never touches another's.
   */
  part: number;
  /** Blocks scanned for a receipt, about three days. */
  lookback: bigint;
  /** Blocks in about a week, for the relayer's "established account" check. */
  week: bigint;
  /** Most the relayer adds to the paymaster's deposit in a day, in wei. */
  dailyTopUp: bigint;
  /** What a new account roughly costs to activate, for the activation hint. */
  activateHint: string;
  /** Fee ceiling per gas, far above normal: anything higher is a lying provider. */
  maxFeePerGas: bigint;
  /** How far apart the two providers' base fees may be, on top of 50%. */
  feeSlack: bigint;
  /**
   * The relayer's providers, when the public one rate limits Cloudflare: reads
   * fall through the list, broadcasts go to the first only (it must accept
   * eth_sendRawTransactionConditional).
   */
  relayRpcs?: string[];
  /** Blocks the relayer scans for a receipt event; some providers cap log ranges. */
  relayLogRange?: bigint;
}

const robinhood = defineChain({
  id: 4663,
  name: 'Robinhood Chain',
  nativeCurrency: { name: 'Ether', symbol: 'ETH', decimals: 18 },
  rpcUrls: { default: { http: ['https://rpc.mainnet.chain.robinhood.com'] } },
  blockExplorers: { default: { name: 'Blockscout', url: 'https://robinhoodchain.blockscout.com' } },
});

export const CHAINS: Net[] = [
  {
    id: apeChain.id,
    name: 'ApeChain',
    symbol: 'APE',
    viem: apeChain,
    rpc: 'https://rpc.apechain.com/http',
    cross: 'https://apechain.drpc.org',
    explorer: 'https://apescan.io',
    explorerName: 'Apescan',
    part: 0,
    lookback: 500_000n,
    week: 600_000n,
    dailyTopUp: 2_000_000_000_000_000_000n,
    activateHint: 'roughly 0.2 APE',
    maxFeePerGas: 500_000_000_000n,
    feeSlack: 1_000_000_000n,
  },
  {
    id: 4663,
    name: 'Robinhood Chain',
    symbol: 'ETH',
    viem: robinhood,
    rpc: 'https://rpc.mainnet.chain.robinhood.com',
    cross: 'https://robinhood.drpc.org',
    explorer: 'https://robinhoodchain.blockscout.com',
    explorerName: 'Blockscout',
    part: 1,
    lookback: 2_000_000n,
    week: 5_600_000n,
    dailyTopUp: 2_000_000_000_000_000n,
    activateHint: 'well under 0.001 ETH',
    maxFeePerGas: 2_000_000_000n,
    feeSlack: 10_000_000n,
    // The official RPC rate limits Cloudflare's addresses. dRPC last: it has
    // history (the account age check) but no conditional sends.
    relayRpcs: ['https://4663.rpc.thirdweb.com', 'https://robinhood-rpc.publicnode.com', 'https://rpc.mainnet.chain.robinhood.com', 'https://robinhood.drpc.org'],
    relayLogRange: 900n,
  },
];

export const netById = (id: number) => CHAINS.find((c) => c.id === id);

/**
 * Domain of the shared first recovery key: not a real chain id, so it never
 * collides with a key bound to one chain ("quanta" in ASCII).
 */
export const SHARED_RECOVERY_DOMAIN = 0x7175616e7461;
/** Leaves of the shared first recovery key each chain owns: chain n signs only in [n * PART, (n + 1) * PART). */
export const RECOVERY_PART = 1024;

// Every chain's share must fit inside the 4,096 leaf recovery tree.
for (const c of CHAINS) if ((c.part + 1) * RECOVERY_PART > 4096 || CHAINS.some((o) => o !== c && o.part === c.part)) throw new Error('recovery shares overlap');
