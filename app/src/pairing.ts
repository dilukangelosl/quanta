// Device linking codes, shared by the wallet and the relay server.
//
// The new device shows one 20 character code: 12 characters that commit to
// its public key (60 bits) and an 8 character random secret (40 bits). The
// user types the whole code on a device that already has the wallet.
//  * The commitment lets the approving device check that the key the server
//    hands it is the new device's key, so the server can not swap in its own.
//  * The secret never touches the server. The approving device uses it to key
//    the 6 character confirm code over (account, slot, key). The server can
//    compute nothing about that code, so it can not make the new device accept
//    an account it controls; it gets one online guess at 30 bits.
import { concat, hexToBytes, keccak256, numberToBytes, toBytes, type Address, type Hex } from 'viem';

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

export const COMMIT_CHARS = 12;
export const SECRET_CHARS = 8;
export const LINK_CHARS = COMMIT_CHARS + SECRET_CHARS;
export const CONFIRM_CHARS = 6;

// Every input is converted to bytes explicitly before hashing.
const tag = (s: string) => toBytes(s);
const key = (k: DeviceKey) => [numberToBytes(k.height, { size: 1 }), hexToBytes(k.root), hexToBytes(k.pkSeed)];

/** The 12 character commitment to a device key, also its mailbox id. */
export function commitment(chainId: number, k: DeviceKey) {
  return base32(keccak256(concat([tag('quanta.link.v2'), numberToBytes(chainId, { size: 8 }), ...key(k)])), COMMIT_CHARS);
}

/** 8 random base32 characters, generated and shown only on the new device. */
export function newSecret() {
  const r = crypto.getRandomValues(new Uint8Array(SECRET_CHARS));
  return Array.from(r, (b) => ALPHABET[b & 31]).join('');
}

export function confirmCode(secret: string, address: Address, slot: number, k: DeviceKey) {
  return base32(
    keccak256(
      concat([tag('quanta.link.ok.v2'), tag(secret), hexToBytes(address), numberToBytes(slot, { size: 1 }), ...key(k)]),
    ),
    CONFIRM_CHARS,
  );
}

/** Uppercase, drop separators, map the characters people confuse. */
export const normalizeCode = (s: string) =>
  s.toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0').replace(/U/g, 'V');

export const formatCode = (c: string) => c.match(/.{1,4}/g)!.join('-');

/** Split a typed 20 character link code into its commitment and secret. */
export function parseLinkCode(typed: string) {
  const c = normalizeCode(typed);
  if (c.length !== LINK_CHARS || [...c].some((ch) => !ALPHABET.includes(ch))) return null;
  return { commitment: c.slice(0, COMMIT_CHARS), secret: c.slice(COMMIT_CHARS) };
}
