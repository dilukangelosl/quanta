<p align="center">
  <img src="assets/banner.png" alt="Quanta" width="100%">
</p>

# Quanta

Quanta is an ERC 4337 smart account that is controlled only by a hash based signature. No ECDSA, no owner EOA, no fallback key. If a large quantum computer shows up tomorrow, nothing in this account gets easier to break.

> **Status: unaudited research code.** Do not hold funds you care about in it yet. Reviews and attacks are very welcome, see [SECURITY.md](SECURITY.md).

## Why hash based signatures

Every EOA and nearly every smart wallet today ultimately trusts secp256k1 or P256. Shor's algorithm breaks both, and every public key that has ever signed a transaction is already on chain waiting.

The NIST lattice schemes (ML DSA, FN DSA) are the long term answer for most systems, but verifying them in the EVM costs millions of gas and their implementations are young. Stateful hash based signatures (XMSS, LMS, standardised in RFC 8391 and NIST SP 800 208) rely on nothing except a hash function. Grover only gives a square root speedup against keccak256, which leaves around 128 bits of security. They are also cheap to verify on chain.

The price is state: each one time key may sign exactly once. Quanta is built around making that rule impossible to break by accident.

## How it works

```
master secret ──► epoch key tree (2^h Winternitz keys, w = 16)
                         │
                         ▼
                    Merkle root  ──► stored in QuantaAccount

sign(userOpHash) = WOTS signature of leaf i  +  Merkle auth path
validateUserOp   = recompute root, check i >= nextLeaf, set nextLeaf = i + 1
```

* **One time keys are enforced on chain.** The account stores `nextLeaf` and rejects any leaf at or below the last accepted one. Skipping leaves is allowed, reusing them is not.
* **Signers persist before they sign.** The SDK `Signer` writes the next leaf counter to durable storage before it releases a signature. A crash can waste a leaf, never reuse one.
* **Rotation without rollback.** `rotateKey` installs a fresh tree through a signed user operation. Every root the account has used is remembered, so an old tree can never come back.
* **Tweaked hashing.** Every keccak call includes the public seed and its exact position (leaf, chain, step, tree level), which blocks multi target attacks.
* **Small surface.** No proxy, no upgrade path, no modules, no ERC 1271. The code you audit is the code that runs.

Validation costs roughly 190k gas, plus about 2.2k calldata bytes for the signature.

## Repository layout

| Path | What it is |
| --- | --- |
| `src/XMSS.sol` | Winternitz plus Merkle verifier |
| `src/QuantaAccount.sol` | The ERC 4337 account |
| `src/QuantaFactory.sol` | CREATE2 factory used as the initCode factory |
| `sdk/` | TypeScript key generation, signing and the stateful `Signer` |
| `native/` | Rust `quanta-keygen`, parallel key tree derivation for large trees |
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
const tree = deriveKeyTree(master, /* epoch */ 0, /* height */ 10); // 1024 signatures

const signer = new Signer(tree, nextLeafFromDisk, async (next) => {
  await durablyStore(next); // must hit disk before resolving
});

userOp.signature = await signer.sign(userOpHash);
```

### Large key trees

Height 10 takes about 5 seconds in JavaScript, height 16 would take minutes. The native generator does height 16 (65,536 signatures) in about 3 seconds on an 8 core laptop:

```sh
cd native && cargo build --release
./target/release/quanta-keygen 0 16 leaves.bin < master.hex
```

The master secret is read from stdin so it stays out of shell history and process listings. Only public leaves are written. Load them in the SDK:

```ts
const tree = loadKeyTree(master, 0, 16, readFileSync('leaves.bin'));
```

`loadKeyTree` recomputes the first, last and a random sample of leaves in JavaScript and refuses the file if any of them differ.

Deploy through `QuantaFactory.createAccount(root, pkSeed, height, salt)` and point your bundler at the EntryPoint the factory was built with (v0.7 or v0.8).

## Known limitations

* Key generation in the browser is still JavaScript only. A WASM build of `native/` is the obvious next step.
* The master secret has to be backed up, and after a restore the signer needs a safe starting leaf. See SECURITY.md.
* No social recovery yet. Any recovery path has to be post quantum too, and that design is still open.
* Contract deployment and bundler submission still pass through ECDSA EOAs you do not control. Those can not move your funds, but they can censor.

## License

Apache 2.0
