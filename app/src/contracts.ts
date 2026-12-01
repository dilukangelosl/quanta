import { concat, encodeAbiParameters, getContractAddress, pad, parseAbi, type Address, type Hex } from 'viem';
import { entryPoint07Address } from 'viem/account-abstraction';
import { ACCOUNT_INIT_CODE } from './accountInitCode.ts';

/** QuantaFactory on ApeChain, deployed by script/Deploy.s.sol. */
export const FACTORY = '0xfFf139c0686507b29070c40629B8b4811E839096' as const;
/** QuantaPaymaster: pays for a recovery key's resetDevices, once per account every 30 days. */
export const PAYMASTER = '0x7216277Ad492EB5F105C6B203d191B764236cC74' as const;
/** QuantaRescue v5.9: the relayer funds the paymaster through it, atomically. */
export const RESCUE = '0x994193B1E21D0BAAF06F93DDD78B4bcb39a16B59' as const;
/** keccak256 of the runtime code of every account this factory deploys. */
export const ACCOUNT_CODEHASH = '0x697df1443849c36aeef5a9fe2be0bd40c0e9a7d5599b955996c5b3a8bf24a17f' as const;

export const factoryAbi = parseAbi([
  'function createAccount(bytes32 root, bytes32 pkSeed, uint8 height) returns (address)',
  'function getAddress(bytes32 root, bytes32 pkSeed, uint8 height) view returns (address)',
]);

export const accountAbi = parseAbi([
  'struct Call { address target; uint256 value; bytes data; }',
  'struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }',
  'function executeUserOp(PackedUserOperation userOp, bytes32 userOpHash)',
  'event KeySet(uint256 indexed slot, bytes32 root, bytes32 pkSeed, uint8 height, uint40 activeAfter)',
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

export const paymasterAbi = parseAbi(['function lastReset(address) view returns (uint256)']);
/** QuantaPaymaster's limits, checked before a recovery leaf is spent on a reset it would refuse. */
export const PAYMASTER_INTERVAL_S = 30 * 24 * 60 * 60;
export const PAYMASTER_MAX_FEE = 250_000_000_000n;

export const rescueAbi = parseAbi([
  'struct PackedUserOperation { address sender; uint256 nonce; bytes initCode; bytes callData; bytes32 accountGasLimits; uint256 preVerificationGas; bytes32 gasFees; bytes paymasterAndData; bytes signature; }',
  'function depositAndHandle(address payee, uint256 required, PackedUserOperation[] ops, address beneficiary) payable',
]);
