// Writes test/vectors/xmss.json, consumed by the Foundry tests to prove that
// the TypeScript signer and the Solidity verifier agree byte for byte.
import { writeFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { deriveKeyTree, signWithLeaf, encodeSignature } from '../src/xmss.ts';

const hex = (b: Uint8Array) => '0x' + bytesToHex(b);
const height = 4;
const chainId = 33139;
const tree = deriveKeyTree(keccak_256(utf8ToBytes('quanta test vector master, never use for funds')), { chainId, epoch: 0, height });

const cases = [0, 1, 6, 15].map((leaf) => {
  const message = keccak_256(utf8ToBytes(`user op ${leaf}`));
  return { leaf, message: hex(message), signature: hex(encodeSignature(signWithLeaf(tree, leaf, message))) };
});

writeFileSync(
  new URL('../../test/vectors/xmss.json', import.meta.url),
  JSON.stringify({ chainId, root: hex(tree.root), pkSeed: hex(tree.pkSeed), height, cases }, null, 2) + '\n',
);
