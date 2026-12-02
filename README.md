<p align="center">
  <img src="assets/banner.png" alt="Quanta" width="100%">
</p>

# Quanta

Quanta is an ERC 4337 smart account that is controlled only by a hash based signature. No ECDSA, no owner EOA, no fallback key. If a large quantum computer shows up tomorrow, nothing in this account gets easier to break.

> **Status: unaudited research code.** Do not hold funds you care about in it yet. Reviews and attacks are very welcome, see [SECURITY.md](SECURITY.md).

## Deployments

| Chain | Contract | Address |
| --- | --- | --- |
| ApeChain (33139) | QuantaFactory v5.1 | [`0xfFf139c0686507b29070c40629B8b4811E839096`](https://apescan.io/address/0xfFf139c0686507b29070c40629B8b4811E839096#code) |
| ApeChain (33139) | QuantaPaymaster v5.13 | [`0x7216277Ad492EB5F105C6B203d191B764236cC74`](https://apescan.io/address/0x7216277Ad492EB5F105C6B203d191B764236cC74#code) |
| ApeChain (33139) | QuantaRescue v5.9 | [`0x994193B1E21D0BAAF06F93DDD78B4bcb39a16B59`](https://apescan.io/address/0x994193B1E21D0BAAF06F93DDD78B4bcb39a16B59#code) |
| ApeChain (33139) | EntryPoint v0.7 | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` |
| Robinhood Chain (4663) | QuantaFactory, QuantaPaymaster, QuantaRescue | Same addresses as above (CREATE2), [Blockscout](https://robinhoodchain.blockscout.com/address/0xfFf139c0686507b29070c40629B8b4811E839096) |

Source is verified on Apescan and [Sourcify](https://repo.sourcify.dev/33139/0xfFf139c0686507b29070c40629B8b4811E839096). The factory is deployed through the canonical CREATE2 deployer, so it gets the same address on any chain with EntryPoint v0.7.

Retired factories: v1 `0x73D026d5670FdB2000e495BeD499b2BaE08b271C`, v2 `0x64d469bCF71B056d03De8D3f3DC4dDf986fFe685`, v3 `0x5071c0Faf524804755CE208754F6E3E3d9f32F56`, v4 `0x1b7Ab790793192c4DFaB318D46d0FE293F51d772` and v5 `0xF573220D418612B14fF2008C26c4f391EfE93B7d`. Retired paymasters: v5.2 `0xe258678e675a73B51ad8bdB41567788e5d189913` and v5.3 `0xA9b59bf721eBdbB6Bf03Afb3eaCe8b97e664a68f` and v5.4 `0xc5720424E9EeB5bA0ac73d1CC12ae60C3445d3A3` (their leftover deposits are not used by the app). Retired rescue helpers: v5.1 `0x1Ab3BDAa96DEb8dC8109141Ad785b9DE3151c673` and v5.5 `0xa144c4F1aC431cC37eCA21c48dAd8B07B7AD03b4`. Their accounts keep working on chain, but the current wallet does not open them.

The wallet is live at https://quanta.blocklabsstudio.com (a Cloudflare Worker that also runs the relayer).

## Using the wallet

Every device gets its own key. Your 24 words are a recovery key, not something any device keeps.

1. **Create.** Write down the 24 word recovery phrase, then set a password for this device. Quanta builds two key sets on the device: the recovery key from your phrase, and a random key that belongs only to this device.
2. **Fund and activate.** Send APE to your address, then press Activate. One transaction, signed with the recovery key, deploys the account and registers this device. A new account costs roughly 0.2 APE in fees. After that the app wipes the phrase; the paper copy is the only one.
3. **Send.** Enter a recipient and amount. The review shows the most the network fee can be; confirm with your password and the wallet signs exactly what you reviewed.
4. **Add a device.** On the new device choose *Link to a wallet on another device*. It shows a 20 character code and six words. Type the code under Devices on a device you already have, with your password, check the six words match, and approve. That device then shows a 12 character code and its account address; type the code on the new device, check it shows the same address, and finish. The new device never sees your phrase. It can sign 24 hours later; until then every other device shows it, so a device approved by mistake or by trickery can be removed before it acts.
5. **Lost a device.** Remove it from the Devices list on any other device (your password is asked again). If every device is gone, or one was stolen, *Restore with recovery phrase* on a new one. That first removes every device (a paymaster pays this step, so emptying the account does not stop it; see SECURITY.md for the daily sponsorship limits; on the website you can also pay every step from another wallet, in one transaction each, so a thief can not take the fee), then rotates the recovery key and registers the new device. No device can touch the recovery key.
6. **Watch key health.** Each device has 1,024 signatures per key set. Rotate when fewer than 64 are left; the last 4 are kept for the rotation itself.

Where to run it:

* **Desktop:** the Chrome extension in `app/dist-ext` (`npm run build:extension`, then load it unpacked or publish it). Its storage is private to the extension and survives clearing browsing data. Loaded unpacked from your own build it runs only that code; a store install updates itself.
* **Mobile:** open the site and use *Add to Home Screen*, and keep using the installed app (on iOS its storage is separate from Safari's). The browser will not evict it automatically, but deleting the app, clearing its site data or uninstalling the extension deletes that device's key: remove it from another device and keep your recovery phrase.

The extension is the most trusted way to run Quanta: its code is fixed at install time. The website and the installed mobile app load their code from the server each time, so they trust whoever runs the server not to ship malicious code.

Run it locally:

```sh
cd sdk && npm ci && cd ../app && npm ci
cp .env.example .env.local   # set RELAYER_PRIVATE_KEY to a dedicated key holding a little APE
npm run dev
```

### The relayer

No public ERC 4337 bundler serves ApeChain yet, so `app/relayer` is a small one, deployed with the wallet as a Cloudflare Worker (`app/worker`, `npm run deploy`). It pays gas for `handleOps` up front and the EntryPoint refunds it from the user's account, so its key only holds a small float. It can delay or refuse operations but it can never move funds, because every operation is authorised by one of the account's hash based keys.

The relayer's state lives in one Durable Object and the link mailbox in another, so the per account lock, the submission queue and the mailbox are each consistent across the whole deployment. A Cloudflare rate limit sits in front. The relayer key is a Worker secret (`wrangler secret put RELAYER_PRIVATE_KEY`).

## Why hash based signatures

Every EOA and nearly every smart wallet today ultimately trusts secp256k1 or P256. Shor's algorithm breaks both, and every public key that has ever signed a transaction is already on chain waiting.

The NIST lattice schemes (ML DSA, FN DSA) are the long term answer for most systems, but verifying them in the EVM costs millions of gas and their implementations are young. Stateful hash based signatures (XMSS, LMS, standardised in RFC 8391 and NIST SP 800 208) rely on nothing except a hash function. Grover only gives a square root speedup against keccak256, which leaves around 128 bits of security. They are also cheap to verify on chain.

The price is state: each one time key may sign exactly once. Quanta is built around making that rule impossible to break by accident.

## How it works

```
recovery phrase ──► recovery key tree (2^12) ──► slot 0   (address commits to it)
device secret A ──► device key tree   ─────────► slot 1   ┐
device secret B ──► device key tree   ─────────► slot 2   ├─ QuantaAccount, one counter each
                                                          ┘
sign(userOpHash) = slot + WOTS signature of leaf i + Merkle auth path
validateUserOp   = recompute that slot's root, check i >= nextLeaf, set nextLeaf = i + 1
```

* **One counter per signer.** Each slot has its own key tree and its own on chain `nextLeaf`. Devices never draw from a shared pool of one time keys, so there is nothing to coordinate between them and no server to trust for it.
* **One time keys are enforced on chain.** Within a slot the account rejects any leaf at or below the last accepted one. Skipping leaves is allowed, reusing them is not.
* **Losing storage is losing a device, never reusing a key.** A device's secret and its counter live in the same storage. If that storage disappears the device simply can not sign; remove its slot.
* **The phrase is a recovery key, not a hot key.** It is only held, encrypted, until setup lands. Restoring rotates the recovery key, so each recovery tree signs only a handful of times.
* **Signer aware key management.** Operations execute through `executeUserOp`, so the account knows which slot signed, and refuses to execute for a key that is no longer the one that validated the op. Devices can add devices, remove devices and rotate their own key. Only the recovery key can rotate itself or remove every device, a new device can only go into an empty slot, and a device added by another device waits 24 hours before it can sign. Each slot signs in its own nonce lane.
* **No key set comes back.** Seeds are derived from secret, chain id, factory, height and epoch. The account remembers every public seed it has used in any slot, and the factory has no salt, so the wallet's own account for a key set is fixed. Anyone can deploy another account around a public key, but the wallet never signs for it, and one signature per leaf gives nothing to forge from.
* **Tweaked hashing.** Every keccak call includes the public seed and its exact position (leaf, chain, step, tree level), and the message digest binds the root, which blocks multi target attacks.
* **Small surface.** No proxy, no upgrade path, no modules, no ERC 1271. The code you audit is the code that runs.

Validation costs roughly 205k gas, plus about 2.7k calldata bytes for the signature.

## Repository layout

| Path | What it is |
| --- | --- |
| `src/XMSS.sol` | Winternitz plus Merkle verifier |
| `src/QuantaAccount.sol` | The ERC 4337 account, one key slot per device |
| `src/QuantaFactory.sol` | CREATE2 factory used as the initCode factory |
| `src/QuantaPaymaster.sol` | Pays for a recovery key's reset of every device, once per account every 30 days |
| `src/QuantaRescue.sol` | Brings a deposit up to one operation's prefund on chain and runs it atomically; the relayer sends paid resets through it |
| `sdk/` | TypeScript key generation, signing and the stateful `Signer` |
| `native/` | Rust `quanta-keygen`, parallel key tree derivation for large trees |
| `app/` | The wallet (web, installable on mobile, and the Chrome extension) |
| `app/worker`, `app/relayer` | Cloudflare Worker: relayer and device link mailbox |
| `test/vectors/` | Signatures produced by the SDK and verified by the Solidity tests |

## Building and testing

You need [Foundry](https://getfoundry.sh) and Node 22.18 or newer.

```sh
git clone --recursive https://github.com/dilukangelosl/quanta
cd quanta
forge test

cd sdk
npm ci
npm test
npm run vectors   # regenerate cross implementation vectors
```

## Using the SDK

```ts
import { deriveKeyTree, Signer } from '@quanta/sdk';

// 32 bytes from a CSPRNG, backed up like a seed phrase.
const tree = deriveKeyTree(master, { chainId: 33139, factory: '0xfFf139c0686507b29070c40629B8b4811E839096', epoch: 0, height: 10 }); // 1024 signatures

const signer = new Signer(tree, nextLeafFromDisk, async (next) => {
  await durablyStore(next); // must hit disk before resolving
});

userOp.signature = await signer.sign(userOpHash, slot); // the account slot this key is installed in
```

### Large key trees

Height 10 takes about 5 seconds in JavaScript, height 16 would take minutes. The native generator does height 16 (65,536 signatures) in about 3 seconds on an 8 core laptop:

```sh
cd native && cargo build --release
./target/release/quanta-keygen 33139 0xfFf139c0686507b29070c40629B8b4811E839096 0 16 leaves.bin < master.hex   # chain id, factory, epoch, height
```

The master secret is read from stdin so it stays out of shell history and process listings. Only public leaves are written. Load them in the SDK:

```ts
const id = { chainId: 33139, factory: '0xfFf139c0686507b29070c40629B8b4811E839096', epoch: 0, height: 16 };
const tree = loadKeyTree(master, id, readFileSync('leaves.bin'));
```

`loadKeyTree` recomputes the first, last and a random sample of leaves and refuses the file if any differ. That catches mistakes, not a deliberately planted leaf: only load leaf files from code you trust, or pass `Infinity` as the last argument to recompute every leaf.

Deploy through `QuantaFactory.createAccount(root, pkSeed, height)`; operations call `executeUserOp` with `abi.encode(Call[])` after the selector and point your bundler at the EntryPoint the factory was built with (v0.7 or v0.8).

## Known limitations

* Key generation in the browser is still JavaScript only. A WASM build of `native/` is the obvious next step.
* Two uncoordinated restores from the same phrase (two browsers, or retrying on another device after one seemed to fail) pick overlapping recovery leaves about 1 time in 340. Restore on one device and wait for it.
* Every device can spend everything; a newly linked device waits 24 hours, and the recovery key is protected from devices. Per device spending limits are not built yet.
* Contract deployment and bundler submission still pass through ECDSA EOAs you do not control. Those can not move your funds, but they can censor.
* The wallet only sends APE for now. Tokens, NFTs and dapp connections are next.

## License

Apache 2.0
