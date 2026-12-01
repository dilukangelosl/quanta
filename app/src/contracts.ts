import { concat, encodeAbiParameters, getContractAddress, pad, parseAbi, type Address, type Hex } from 'viem';
import { entryPoint07Address } from 'viem/account-abstraction';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';

/** QuantaFactory on ApeChain, deployed by script/Deploy.s.sol. */
export const FACTORY = '0x64d469bCF71B056d03De8D3f3DC4dDf986fFe685' as const;
/** keccak256 of the runtime code of every account this factory deploys. */
export const ACCOUNT_CODEHASH = '0xd4c129d2ddff4157b759c87cef734c9749da27ce1d8e2f0d2c6537dd0cc76196' as const;

export const factoryAbi = parseAbi([
  'function createAccount(bytes32 root, bytes32 pkSeed, uint8 height) returns (address)',
  'function getAddress(bytes32 root, bytes32 pkSeed, uint8 height) view returns (address)',
]);

export const accountAbi = parseAbi([
  'struct Call { address target; uint256 value; bytes data; }',
  'function execute(address target, uint256 value, bytes data)',
  'function executeBatch(Call[] calls)',
  'function rotateKey(bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight)',
  'function root() view returns (bytes32)',
  'function pkSeed() view returns (bytes32)',
  'function nextLeaf() view returns (uint32)',
  'function height() view returns (uint8)',
]);

/** CREATE2 address of the account for a key, computed locally (QuantaFactory.getAddress). */
export function accountAddress(root: Hex, pkSeed: Hex, height: number): Address {
  const args = encodeAbiParameters(
    [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint8' }],
    [entryPoint07Address, root, pkSeed, height],
  );
  return getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt: pad('0x0'), bytecode: concat([ACCOUNT_INIT_CODE, args]) });
}
