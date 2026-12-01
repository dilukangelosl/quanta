import { concat, encodeAbiParameters, getContractAddress, pad, parseAbi, type Address, type Hex } from 'viem';
import { entryPoint07Address } from 'viem/account-abstraction';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';

/** QuantaFactory on ApeChain, deployed by script/Deploy.s.sol. */
export const FACTORY = '0xF573220D418612B14fF2008C26c4f391EfE93B7d' as const;
/** QuantaRescue: funds a deposit and runs one operation atomically (recovery resets). */
export const RESCUE = '0x204E976B96a90a5C04035612eB03fac72815Cb14' as const;
/** keccak256 of the runtime code of every account this factory deploys. */
export const ACCOUNT_CODEHASH = '0x92075e5651d81e3cece095a835f21aa82a9b2b6fba5ced0d2166413b673649a2' as const;

export const factoryAbi = parseAbi([
  'function createAccount(bytes32 root, bytes32 pkSeed, uint8 height) returns (address)',
  'function getAddress(bytes32 root, bytes32 pkSeed, uint8 height) view returns (address)',
]);

export const accountAbi = parseAbi([
  'struct Call { address target; uint256 value; bytes data; }',
  'struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }',
  'function executeUserOp(PackedUserOperation userOp, bytes32 userOpHash)',
  'function addKey(uint256 slot, bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight)',
  'function rotateKey(bytes32 newRoot, bytes32 newPkSeed, uint8 newHeight)',
  'function removeKey(uint256 slot)',
  'function resetDevices()',
  'function keys(uint256 slot) view returns (bytes32 root, bytes32 pkSeed, uint32 nextLeaf, uint8 height, uint40 activeAfter)',
  'function usedSeeds(bytes32 seed) view returns (bool)',
]);

/** CREATE2 address of the account for a key, computed locally (QuantaFactory.getAddress). */
export function accountAddress(root: Hex, pkSeed: Hex, height: number): Address {
  const args = encodeAbiParameters(
    [{ type: 'address' }, { type: 'bytes32' }, { type: 'bytes32' }, { type: 'uint8' }],
    [entryPoint07Address, root, pkSeed, height],
  );
  return getContractAddress({ opcode: 'CREATE2', from: FACTORY, salt: pad('0x0'), bytecode: concat([ACCOUNT_INIT_CODE, args]) });
}

export const rescueAbi = parseAbi([
  'struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }',
  'function depositAndHandle(PackedUserOperation[] ops, address beneficiary) payable',
]);
