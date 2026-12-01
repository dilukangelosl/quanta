//! quanta-keygen: derive a key tree's public leaves natively.
//!
//!   quanta-keygen <chain_id> <factory> <epoch> <height> <out.bin>  < master.hex
//!
//! The master secret is read from stdin (64 hex chars, optional 0x) so it never
//! shows up in shell history or process listings. Writes 32 * 2^height bytes of
//! leaves to <out.bin> and prints the root and pkSeed. Load the file with
//! loadKeyTree() from the SDK.

use std::io::Read;
use zeroize::Zeroizing;

fn fail(msg: &str) -> ! {
    eprintln!("quanta-keygen: {msg}");
    std::process::exit(1)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        fail("usage: quanta-keygen <chain_id> <factory> <epoch> <height> <out.bin> < master.hex");
    }
    let chain_id: u64 = args[1].parse().unwrap_or_else(|_| fail("bad chain id"));
    let f = args[2].trim_start_matches("0x");
    if f.len() != 40 || !f.bytes().all(|c| c.is_ascii_hexdigit()) {
        fail("factory must be a 20 byte hex address");
    }
    let mut factory = [0u8; 20];
    for i in 0..20 {
        factory[i] = u8::from_str_radix(&f[2 * i..2 * i + 2], 16).unwrap();
    }
    let epoch: u32 = args[3].parse().unwrap_or_else(|_| fail("bad epoch"));
    let height: u8 = args[4].parse().unwrap_or_else(|_| fail("bad height"));
    if !(1..=quanta_keygen::MAX_HEIGHT).contains(&height) {
        fail("height must be 1..=20");
    }

    let mut input = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut input)
        .unwrap_or_else(|_| fail("cannot read stdin"));
    let s = input.trim().trim_start_matches("0x");
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        fail("master secret must be 32 bytes of hex on stdin");
    }
    let mut master = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        master[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }

    let seeds = quanta_keygen::Seeds::derive(&master, chain_id, &factory, epoch, height);
    let leaves = seeds.leaves(height);
    let root = quanta_keygen::root(&seeds.pk, &leaves);
    std::fs::write(&args[5], leaves.concat())
        .unwrap_or_else(|e| fail(&format!("cannot write output: {e}")));
    println!(
        "root   0x{}\npkSeed 0x{}\nheight {height}",
        hex(&root),
        hex(&seeds.pk)
    );
}
