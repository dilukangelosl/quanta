// Device linking codes, shared by the wallet and the relay server.
//
// The server only relays public data, and two short codes keep it honest:
//  * The link code shown on the new device commits to its public key
//    (60 bits). The existing device checks the key it fetches against it, so
//    the server can not swap in a key of its own.
//  * The confirm code shown on the existing device commits to the account
//    address, the slot and the new key (30 bits). It never goes through the
//    server; the user types it on the new device, so the server can not point
//    the new device at an account it controls.
import { keccak256, concat, toBytes, numberToBytes, type Address, type Hex } from 'viem';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford base32, no I L O U

function base32(hash: Hex, chars: number) {
  const bits = BigInt(hash) >> BigInt(256 - chars * 5);
  let out = '';
  for (let i = chars - 1; i >= 0; i--) out += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  return out;
}

export interface DeviceKey {
  root: Hex;
  pkSeed: Hex;
  height: number;
}

export const LINK_CODE_CHARS = 12;
export const CONFIRM_CODE_CHARS = 6;

export function linkCode(chainId: number, k: DeviceKey) {
  return base32(
    keccak256(concat([toBytes('quanta.link.v1'), numberToBytes(chainId, { size: 8 }), numberToBytes(k.height, { size: 1 }), k.root, k.pkSeed])),
    LINK_CODE_CHARS,
  );
}

export function confirmCode(address: Address, slot: number, k: DeviceKey) {
  return base32(
    keccak256(concat([toBytes('quanta.link.ok.v1'), address, numberToBytes(slot, { size: 1 }), k.root, k.pkSeed])),
    CONFIRM_CODE_CHARS,
  );
}

/** Uppercase, drop separators, map the characters people confuse. */
export const normalizeCode = (s: string) =>
  s.toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0').replace(/U/g, 'V');

export const formatCode = (c: string) => c.match(/.{1,4}/g)!.join('-');
