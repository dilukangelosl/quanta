// Device linking codes, shared by the wallet and the relay server.
//
// The new device shows one 20 character code:
//   11 characters  commitment C = H(secret, chain, key), also the mailbox id
//    8 characters  random secret S (40 bits), never sent to the server
//    1 character   check digit, so a typo is caught before anything goes on chain
// The user types the whole code on a device that already has the wallet.
//  * The approving device recomputes C from S and the key the server returns.
//    Because C is keyed with S, a server that wants to swap in its own key has
//    to guess S as well as find a 55 bit collision: about 2^95 work, with
//    nothing to precompute across pending links.
//  * The approving device then shows a 6 character confirm code keyed with S
//    over (account, slot, key, recovery key). The server knows none of S, so it
//    can not make the new device accept an account it controls; it gets one
//    online guess at 30 bits.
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

export const COMMIT_CHARS = 11;
export const SECRET_CHARS = 8;
export const LINK_CHARS = COMMIT_CHARS + SECRET_CHARS + 1;
export const CONFIRM_CHARS = 6;

// Every input is converted to bytes explicitly before hashing.
const tag = (s: string) => toBytes(s);
const key = (k: DeviceKey) => [numberToBytes(k.height, { size: 1 }), hexToBytes(k.root), hexToBytes(k.pkSeed)];

/** The 11 character commitment to a device key, keyed with the link secret. Also the mailbox id. */
export function commitment(secret: string, chainId: number, k: DeviceKey) {
  return base32(keccak256(concat([tag('quanta.link.v3'), tag(secret), numberToBytes(chainId, { size: 8 }), ...key(k)])), COMMIT_CHARS);
}

/** 8 random base32 characters, generated and shown only on the new device. */
export function newSecret() {
  const r = crypto.getRandomValues(new Uint8Array(SECRET_CHARS));
  return Array.from(r, (b) => ALPHABET[b & 31]).join('');
}

const check = (body: string) => base32(keccak256(concat([tag('quanta.link.check'), tag(body)])), 1);

/** The full code the new device displays. */
export const linkCode = (commit: string, secret: string) => commit + secret + check(commit + secret);

export function confirmCode(secret: string, address: Address, slot: number, k: DeviceKey, recovery: DeviceKey) {
  return base32(
    keccak256(
      concat([
        tag('quanta.link.ok.v3'),
        tag(secret),
        hexToBytes(address),
        numberToBytes(slot, { size: 1 }),
        ...key(k),
        ...key(recovery),
      ]),
    ),
    CONFIRM_CHARS,
  );
}

/** Uppercase, drop separators, map the characters people confuse. */
export const normalizeCode = (s: string) =>
  s.toUpperCase().replace(/[\s-]/g, '').replace(/[IL]/g, '1').replace(/O/g, '0').replace(/U/g, 'V');

export const formatCode = (c: string) => c.match(/.{1,4}/g)!.join('-');

export const isCommitment = (c: string) => c.length === COMMIT_CHARS && [...c].every((ch) => ALPHABET.includes(ch));

/** Split a typed 20 character link code into commitment and secret, or null if it is malformed or mistyped. */
export function parseLinkCode(typed: string) {
  const c = normalizeCode(typed);
  if (c.length !== LINK_CHARS || [...c].some((ch) => !ALPHABET.includes(ch))) return null;
  const body = c.slice(0, -1);
  if (check(body) !== c.slice(-1)) return null;
  return { commitment: body.slice(0, COMMIT_CHARS), secret: body.slice(COMMIT_CHARS) };
}
