// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Writes the cases that tests/vector_test replays, from the Rust crate `frost-ristretto255` 3.0.0. A case is one
// signing with a trusted dealer: MIN of MAX shares, and some signers. The random bytes that the crate draws are
// written in the case, so that the port can be given the same ones. Each line has its fields in hexadecimal, and "-"
// for no bytes:
//
//   d MIN MAX SIGNERS KEY COEFFICIENTS MESSAGE NONCES
//     GROUP-KEY VERIFYING-SHARES SHARES SIGNATURE VERIFIES-OTHER CHEATER TOO-FEW
//
// MIN and MAX are one byte each, and SIGNERS has one byte for each identifier that signs, in increasing order. KEY is
// the 64 bytes that `SigningKey::new` reduced to the key, and COEFFICIENTS are 64 bytes for each coefficient that
// `split` drew. NONCES has, for each signer in order, the 32 random bytes of its hiding nonce and then those of its
// binding nonce. Then come what the crate made: the group key, the verifying share of each of the MAX identifiers,
// the signature share of each signer, and the signature (R and z). VERIFIES-OTHER is 1 if the signature passes for the
// message with a zero byte after it. CHEATER is the identifier that `aggregate` names when the first signer's share
// is one more than it should be. TOO-FEW is 1 if `sign` refuses a package with MIN - 1 commitments with
// IncorrectNumberOfCommitments.

use frost_ristretto255 as frost;
use frost::keys::{IdentifierList, KeyPackage};
use frost::{Error, Identifier, SigningPackage};
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;

// splitmix64, which keeps each byte it gives so that the case can name them
struct Logged {
    state: u64,
    drawn: Vec<u8>,
}

impl Logged {
    fn new(seed: u64) -> Logged {
        Logged { state: seed, drawn: Vec::new() }
    }
    fn word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    // The bytes drawn since the last call
    fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.drawn)
    }
}

impl RngCore for Logged {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let w = self.word().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        self.drawn.extend_from_slice(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Logged {}

fn hex(out: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        out.push('-');
    }
    for b in bytes {
        write!(out, "{:02x}", b).unwrap();
    }
    out.push(' ');
}

fn id(n: u16) -> Identifier {
    Identifier::try_from(n).unwrap()
}

fn case(out: &mut String, seed: u64, min: u16, max: u16) {
    let mut rng = Logged::new(seed);
    // Which identifiers sign, from MIN of them to all, and the message, chosen by the seed
    let mut pick = Logged::new(seed ^ 0x5eed);
    let count = min + (pick.word() % (max - min + 1) as u64) as u16;
    let mut signers: Vec<u16> = (1..=max).collect();
    while signers.len() > count as usize {
        let at = (pick.word() % signers.len() as u64) as usize;
        signers.remove(at);
    }
    let message: Vec<u8> = (0..(pick.word() % 40)).map(|_| pick.word() as u8).collect();

    let (shares, public) = frost::keys::generate_with_dealer(max, min, IdentifierList::Default, &mut rng).unwrap();
    let drawn = rng.take();
    let (key, coefficients) = drawn.split_at(64);

    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    let mut randomness = Vec::new();
    let mut keys = BTreeMap::new();
    for &s in &signers {
        let kp = KeyPackage::try_from(shares[&id(s)].clone()).unwrap();
        let (n, c) = frost::round1::commit(kp.signing_share(), &mut rng);
        randomness.extend(rng.take());
        nonces.insert(id(s), n);
        commitments.insert(id(s), c);
        keys.insert(id(s), kp);
    }
    let package = SigningPackage::new(commitments.clone(), &message);
    let mut sig_shares = BTreeMap::new();
    let mut share_bytes = Vec::new();
    for &s in &signers {
        let z = frost::round2::sign(&package, &nonces[&id(s)], &keys[&id(s)]).unwrap();
        share_bytes.extend(z.serialize());
        sig_shares.insert(id(s), z);
    }
    let signature = frost::aggregate(&package, &sig_shares, &public).unwrap();
    let mut other = message.clone();
    other.push(0);
    let verifies_other = public.verifying_key().verify(&other, &signature).is_ok();

    // The first signer's share, one more
    let first = id(signers[0]);
    let mut bumped = sig_shares[&first].serialize();
    let mut carry = 1u16;
    for b in bumped.iter_mut() {
        let v = *b as u16 + carry;
        *b = v as u8;
        carry = v >> 8;
    }
    let mut cheating = sig_shares.clone();
    cheating.insert(first, frost::round2::SignatureShare::deserialize(&bumped).unwrap());
    let cheater = match frost::aggregate(&package, &cheating, &public) {
        Err(Error::InvalidSignatureShare { culprits }) => culprits[0].serialize()[0],
        _ => 0,
    };
    // A package of the first MIN - 1 signers' commitments
    let fewer: BTreeMap<_, _> = commitments.iter().take(min as usize - 1).map(|(i, c)| (*i, *c)).collect();
    let small = SigningPackage::new(fewer, &message);
    let too_few = matches!(
        frost::round2::sign(&small, &nonces[&first], &keys[&first]),
        Err(Error::IncorrectNumberOfCommitments)
    );

    out.push_str("d ");
    hex(out, &[min as u8]);
    hex(out, &[max as u8]);
    hex(out, &signers.iter().map(|&s| s as u8).collect::<Vec<_>>());
    hex(out, key);
    hex(out, coefficients);
    hex(out, &message);
    hex(out, &randomness);
    hex(out, &public.verifying_key().serialize().unwrap());
    let mut vs = Vec::new();
    for i in 1..=max {
        vs.extend(public.verifying_shares()[&id(i)].serialize().unwrap());
    }
    hex(out, &vs);
    hex(out, &share_bytes);
    hex(out, &signature.serialize().unwrap());
    write!(out, "{} {} {}", verifies_other as u8, cheater, too_few as u8).unwrap();
    out.push('\n');
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    let mut out = String::new();
    let mut seed = 1u64;
    for max in 3..=7u16 {
        for min in 2..=5u16.min(max) {
            for _ in 0..10 {
                case(&mut out, seed, min, max);
                seed += 1;
            }
        }
    }
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    std::fs::File::create(&path).unwrap().write_all(out.as_bytes()).unwrap();
    println!("oracle: {} cases in {}", out.lines().count(), path);
}
