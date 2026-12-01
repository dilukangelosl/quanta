//! Native key tree derivation for Quanta. Byte for byte identical to
//! sdk/src/xmss.ts and verified on chain by src/XMSS.sol.
//!
//! Only public data (leaves and root) leaves this crate. The secret seed is
//! wiped on drop and the chain scratch buffer after each leaf. Keccak hasher
//! state is not wiped; this is a short lived offline tool.

use rayon::prelude::*;
use sha3::{Digest, Keccak256};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const LEN: usize = 67;
pub const MAX_HEIGHT: u8 = 20;
const MAX_STEP: u8 = 15;

const DOMAIN_CHAIN: u8 = 0;
const DOMAIN_LEAF: u8 = 1;
const DOMAIN_NODE: u8 = 2;
const DOMAIN_SK: u8 = 4;

pub type Hash = [u8; 32];

fn keccak(parts: &[&[u8]]) -> Hash {
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seeds {
    sk: Hash,
    pub pk: Hash,
}

impl Seeds {
    /// Chain id, factory and height are part of the derivation, so key sets
    /// for another chain, deployment or height never share a one time key.
    pub fn derive(
        master: &Hash,
        chain_id: u64,
        factory: &[u8; 20],
        epoch: u32,
        height: u8,
    ) -> Self {
        let mut id = [0u8; 33];
        id[..8].copy_from_slice(&chain_id.to_be_bytes());
        id[8..28].copy_from_slice(factory);
        id[28] = height;
        id[29..].copy_from_slice(&epoch.to_be_bytes());
        Seeds {
            sk: keccak(&[b"quanta.v4.sk", &id, master]),
            pk: keccak(&[b"quanta.v4.pk", &id, master]),
        }
    }

    /// Public key of one Winternitz leaf: every chain walked to its end, compressed.
    pub fn leaf(&self, leaf: u32) -> Hash {
        let idx = leaf.to_be_bytes();
        // pkSeed | domain | leaf | chain | step | x, reused for every step.
        let mut buf = [0u8; 71];
        buf[..32].copy_from_slice(&self.pk);
        buf[32] = DOMAIN_CHAIN;
        buf[33..37].copy_from_slice(&idx);

        let mut compressed = Vec::with_capacity(37 + LEN * 32);
        compressed.extend_from_slice(&self.pk);
        compressed.push(DOMAIN_LEAF);
        compressed.extend_from_slice(&idx);

        for chain in 0..LEN as u8 {
            buf[37] = chain;
            let mut x = keccak(&[&self.sk, &[DOMAIN_SK], &idx, &[chain]]);
            for step in 0..MAX_STEP {
                buf[38] = step;
                buf[39..].copy_from_slice(&x);
                x = Keccak256::digest(buf).into();
            }
            compressed.extend_from_slice(&x);
        }
        buf.zeroize();
        keccak(&[&compressed])
    }

    /// All 2^height leaves, computed in parallel on every core.
    pub fn leaves(&self, height: u8) -> Vec<Hash> {
        assert!((1..=MAX_HEIGHT).contains(&height), "height out of range");
        (0..1u32 << height)
            .into_par_iter()
            .map(|i| self.leaf(i))
            .collect()
    }
}

pub fn root(pk_seed: &Hash, leaves: &[Hash]) -> Hash {
    let mut level = leaves.to_vec();
    let mut height = 0u8;
    while level.len() > 1 {
        height += 1;
        level = level
            .chunks(2)
            .enumerate()
            .map(|(i, p)| {
                keccak(&[
                    pk_seed,
                    &[DOMAIN_NODE, height],
                    &(i as u32).to_be_bytes(),
                    &p[0],
                    &p[1],
                ])
            })
            .collect();
    }
    level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Hash {
        let s = s.trim_start_matches("0x");
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn field(json: &str, key: &str) -> Hash {
        let start = json.find(&format!("\"{key}\": \"")).unwrap() + key.len() + 5;
        unhex(&json[start..start + 66])
    }

    #[test]
    fn matches_sdk_vectors() {
        let json = std::fs::read_to_string("../test/vectors/xmss.json").unwrap();
        let master = keccak(&[b"quanta test vector recovery, never use for funds"]);
        let start = json.find("\"factory\": \"0x").unwrap() + 14;
        let mut factory = [0u8; 20];
        for i in 0..20 {
            factory[i] = u8::from_str_radix(&json[start + 2 * i..start + 2 * i + 2], 16).unwrap();
        }
        let seeds = Seeds::derive(&master, 33139, &factory, 0, 4);
        assert_eq!(seeds.pk, field(&json, "pkSeed"));
        assert_eq!(root(&seeds.pk, &seeds.leaves(4)), field(&json, "root"));
    }
}
