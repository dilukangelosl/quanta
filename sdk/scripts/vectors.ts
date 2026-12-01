// Writes test/vectors/xmss.json, consumed by the Foundry tests to prove that
// the TypeScript signer and the Solidity verifier agree byte for byte.
// `recovery` signs from slot 0, `device` from slot 1, `device2` from slot 2.
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { deriveKeyTree, signWithLeaf, encodeSignature } from '../src/xmss.ts';

const hex = (b: Uint8Array) => '0x' + bytesToHex(b);
const height = 4;
const chainId = 33139;
const factory = '0xF573220D418612B14fF2008C26c4f391EfE93B7d'; // QuantaFactory v5 on ApeChain

function keySet(label: string, slot: number) {
  const tree = deriveKeyTree(keccak_256(utf8ToBytes(`quanta test vector ${label}, never use for funds`)), { chainId, factory, epoch: 0, height });
  const cases = [0, 1, 6, 15].map((leaf) => {
    const message = keccak_256(utf8ToBytes(`${label} user op ${leaf}`));
    return { leaf, message: hex(message), signature: hex(encodeSignature(signWithLeaf(tree, leaf, message), slot)) };
  });
  return { slot, root: hex(tree.root), pkSeed: hex(tree.pkSeed), height, cases };
}

writeFileSync(
  new URL('../../test/vectors/xmss.json', import.meta.url),
  JSON.stringify({ chainId, factory, recovery: keySet('recovery', 0), device: keySet('device', 1), device2: keySet('device2', 2) }, null, 2) + '\n',
);
