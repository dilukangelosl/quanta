import { concat, encodeAbiParameters, getContractAddress, pad, parseAbi, type Address, type Hex } from 'viem';
import { entryPoint07Address } from 'viem/account-abstraction';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';

/** QuantaFactory on ApeChain, deployed by script/Deploy.s.sol. */
export const FACTORY = '0x5071c0Faf524804755CE208754F6E3E3d9f32F56' as const;
/** keccak256 of the runtime code of every account this factory deploys. */
export const ACCOUNT_CODEHASH = '0x52d3341b6e864497ff98cb4080b42cae7b1f3eb0fb3ed421a6c740022d74c72f' as const;

export const factoryAbi = parseAbi([
  'function createAccount(bytes32 root, bytes32 pkSeed, uint8 height) returns (address)',
  'function getAddress(bytes32 root, bytes32 pkSeed, uint8 height) view returns (address)',
]);

export const accountAbi = parseAbi([
  'struct Call { address target; uint256 value; bytes data; }',
  'function execute(address target, uint256 value, bytes data)',
  'function executeBatch(Call[] calls)',
  'function setKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight)',
  'function removeKey(uint256 slot)',
  'function keys(uint256 slot) view returns (bytes32 root, bytes32 pkSeed, uint32 nextLeaf, uint8 height)',
]);

/** CREATE2 address of the account for a key, computed locally (QuantaFactory.getAddress). */
export function accountAddress(root: Hex, pkSeed: Hex, height: number): Address {
  const args = encodeAbiParameters(
    [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint8' }],
    [entryPoint07Address, root, pkSeed, height],
  );
  return getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt: pad('0x0'), bytecode: concat([ACCOUNT_INIT_CODE, args]) });
}
