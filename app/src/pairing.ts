// Device linking, shared by the wallet and the relay server.
//
// The new device shows a 20 character code: 18 random characters (90 bits,
// the secret S) and 2 check characters that catch typos. What the server sees
// would let it check a guess of S, but S has 90 bits, so guessing is hopeless:
//  * the mailbox id is H(S), and the new device uploads its key K with a full
//    256 bit MAC H(S, K), so only someone holding S can check the key;
//  * the approving device adds a fresh random nonce N to its offer and shows
//    a confirm code H(S, N, account, slot, K, recovery key). Without S the
//    server can compute nothing about it.
// Someone who saw the code knows S. Against them: the new device posts its
// key before it shows the code and the mailbox never lets an id be claimed
// twice (not even after it expires), the new device stops showing the code
// after CODE_LIFETIME_MS and checks the mailbox still holds its own key, and
// it refuses if more than one offer matches. A malicious server that also saw
// the code remains out of reach of these checks; see SECURITY.md.
import { concat, hexToBytes, keccak256, numberToBytes, toBytes, type Address, type Hex } from 'viem';
import { wordlist } from '@scure/bip39/wordlists/english.js';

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

export const SECRET_CHARS = 18;
export const CHECK_CHARS = 2;
export const LINK_CHARS = SECRET_CHARS + CHECK_CHARS;
/** The new device stops showing a code after this, well before the mailbox forgets it. */
export const CODE_LIFETIME_MS = 10 * 60_000;
export const CONFIRM_CHARS = 12;

// Every input is converted to bytes explicitly before hashing.
const tag = (s: string) => toBytes(s);
const key = (k: DeviceKey) => [numberToBytes(k.height, { size: 1 }), hexToBytes(k.root), hexToBytes(k.pkSeed)];

/** 18 random base32 characters, generated and shown only on the new device. */
export function newSecret() {
  const r = crypto.getRandomValues(new Uint8Array(SECRET_CHARS));
  return Array.from(r, (b) => ALPHABET[b & 31]).join('');
}

/** Mailbox id: reveals nothing about the secret. */
export const mailboxId = (secret: string) => keccak256(concat([tag('quanta.link.v4.mailbox'), tag(secret)])).slice(2, 34);

/** Binds the uploaded key to the secret; only a holder of the secret can check it. */
export const keyMac = (secret: string, chainId: number, k: DeviceKey) =>
  keccak256(concat([tag('quanta.link.v4.key'), tag(secret), numberToBytes(chainId, { size: 8 }), ...key(k)]));

const check = (body: string) => base32(keccak256(concat([tag('quanta.link.v4.check'), tag(body)])), CHECK_CHARS);

/** The full code the new device displays. */
export const linkCode = (secret: string) => secret + check(secret);

/** A random 64 bit nonce the approving device puts in its offer. */
export const newNonce = () => keccak256(crypto.getRandomValues(new Uint8Array(32))).slice(0, 18) as Hex;

export function confirmCode(secret: string, nonce: Hex, address: Address, slot: number, k: DeviceKey, recovery: DeviceKey) {
  return base32(
    keccak256(
      concat([
        tag('quanta.link.v4.ok'),
        tag(secret),
        hexToBytes(nonce),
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

export const isMailboxId = (id: string) => /^[0-9a-f]{32}$/.test(id);

/** The secret inside a typed 20 character code, or null if it is malformed or mistyped. */
export function parseLinkCode(typed: string) {
  const c = normalizeCode(typed);
  if (c.length !== LINK_CHARS || [...c].some((ch) => !ALPHABET.includes(ch))) return null;
  const secret = c.slice(0, SECRET_CHARS);
  return check(secret) === c.slice(SECRET_CHARS) ? secret : null;
}

/**
 * Six words (66 bits) derived from the device key and the link secret. Both
 * devices show them and the user compares before approving. Keyed with the
 * secret, nothing can be precomputed: someone who knows the secret still has
 * to grind 2^66 keys within the 15 minute window to pass off a key of theirs.
 */
export function fingerprint(secret: string, k: DeviceKey) {
  let bits = BigInt(keccak256(concat([tag('quanta.link.v4.fingerprint'), tag(secret), ...key(k)])));
  const words: string[] = [];
  for (let i = 0; i < 6; i++) {
    words.push(wordlist[Number(bits >> 245n)]);
    bits = (bits << 11n) & ((1n << 256n) - 1n);
  }
  return words.join(' ');
}
