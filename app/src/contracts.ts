import { parseAbi } from 'viem';

/** QuantaFactory on ApeChain, deployed by script/Deploy.s.sol. */
export const FACTORY = '0x73D026d5670FdB2000e495BeD499b2BaE08b271C' as const;
/** keccak256 of the runtime code of every account this factory deploys. */
export const ACCOUNT_CODEHASH = '0xa5bc217b8b8cc3471c35bf9d75b5dae817f215cfef8686fa64c58dd5e37d926b' as const;

export const factoryAbi = parseAbi([
  'function createAccount(bytes32 root, bytes32 pkSeed, uint8 height, uint256 salt) returns (address)',
  'function getAddress(bytes32 root, bytes32 pkSeed, uint8 height, uint256 salt) view returns (address)',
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
