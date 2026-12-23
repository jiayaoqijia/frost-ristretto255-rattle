// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Replays the file that tests/oracle wrote, after the worked example of RFC 9591, appendix E.2. Each case does with
// the proved functions what the oracle did with the Rust crate, from the same random bytes, and compares the bytes
// and outcomes, as the comment at the top of tests/oracle/src/main.rs lists them.

mod worked;

use frost_ristretto255::keys::{split_with_coefficients, KeyPackage, SecretShare, SigningKey};
use frost_ristretto255::round1::{commit_with_randomness, SigningCommitments, SigningNonces};
use frost_ristretto255::round2::sign;
use frost_ristretto255::{aggregate, Error, Identifier, Scalar, SigningPackage};

fn digit(byte: u8) -> u8 {
    if byte < b'a' { byte - b'0' } else { byte - b'a' + 10 }
}

// The bytes of the hexadecimal field at `from`, or none for "-", and where the next field starts
fn field(data: &[u8], from: usize) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    let mut i = from;
    if data[i] == b'-' {
        return (out, i + 2);
    }
    while i < data.len() && data[i] != b' ' && data[i] != b'\n' {
        out.push(digit(data[i]) * 16 + digit(data[i + 1]));
        i += 2;
    }
    (out, i + 1)
}

// A decimal number, and where the next field starts
fn number(data: &[u8], from: usize) -> (usize, usize) {
    let mut n = 0;
    let mut i = from;
    while i < data.len() && data[i] != b' ' && data[i] != b'\n' {
        n = n * 10 + (data[i] - b'0') as usize;
        i += 1;
    }
    (n, i + 1)
}

fn wide(bytes: &[u8]) -> Scalar {
    let mut b = [0u8; 64];
    b.copy_from_slice(bytes);
    Scalar::from_wide(&b)
}

fn thirty_two(bytes: &[u8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b.copy_from_slice(bytes);
    b
}

// The nonces of the signer at `at` in the list, from the case's random bytes
fn nonces(randomness: &[u8], at: usize, share: &Scalar) -> (SigningNonces, SigningCommitments) {
    let hiding = thirty_two(&randomness[64 * at..64 * at + 32]);
    let binding = thirty_two(&randomness[64 * at + 32..64 * at + 64]);
    commit_with_randomness(share, &hiding, &binding)
}

// Whether the case on the line at `from` agrees, and where the next line starts
fn case(data: &[u8], from: usize) -> (bool, usize) {
    let (min, at) = field(data, from + 2);
    let (max, at) = field(data, at);
    let (signers, at) = field(data, at);
    let (key, at) = field(data, at);
    let (coefficient_bytes, at) = field(data, at);
    let (message, at) = field(data, at);
    let (randomness, at) = field(data, at);
    let (group_key, at) = field(data, at);
    let (verifying_shares, at) = field(data, at);
    let (share_bytes, at) = field(data, at);
    let (signature_bytes, at) = field(data, at);
    let (verifies_other, at) = number(data, at);
    let (cheater, at) = number(data, at);
    let (too_few, at) = number(data, at);
    let (min, max) = (min[0] as u16, max[0] as u16);

    let key = SigningKey::from_scalar(wide(&key)).ok().expect("a key that is not zero");
    let mut coefficients = Vec::new();
    let mut i = 0;
    while i + 64 <= coefficient_bytes.len() {
        coefficients.push(wide(&coefficient_bytes[i..i + 64]));
        i += 64;
    }
    let (shares, public) = match split_with_coefficients(&key, &coefficients, max, min, None) {
        Ok(made) => made,
        Err(_) => return (false, at),
    };
    let mut good = public.verifying_key().serialize().ok().expect("no identity").to_vec() == group_key;
    for (n, (_, vs)) in public.verifying_shares().iter().enumerate() {
        good = good && vs.serialize().ok().expect("no identity").to_vec() == verifying_shares[32 * n..32 * n + 32].to_vec();
    }

    // Round one, for each signer
    let mut packages = Vec::new();
    let mut commitments = Vec::new();
    let mut all_nonces = Vec::new();
    for (n, &s) in signers.iter().enumerate() {
        let share = &shares[s as usize - 1].1;
        let copy = SecretShare::new(share.identifier(), share.signing_share(), share.commitment());
        let kp = KeyPackage::try_from(copy).ok().expect("the dealer's share passes");
        let (nonce, commitment) = nonces(&randomness, n, &kp.signing_share());
        commitments.push((kp.identifier(), commitment));
        all_nonces.push(nonce);
        packages.push(kp);
    }
    let package = SigningPackage::new(&commitments, &message);

    // Round two, and the signature
    let mut sig_shares = Vec::new();
    let mut n = 0;
    for nonce in all_nonces {
        match sign(&package, nonce, &packages[n]) {
            Ok(z) => {
                good = good && z.serialize().to_vec() == share_bytes[32 * n..32 * n + 32].to_vec();
                sig_shares.push((packages[n].identifier(), z));
            }
            Err(_) => good = false,
        }
        n += 1;
    }
    match aggregate(&package, &sig_shares, &public) {
        Ok(signature) => {
            let mut bytes = signature.r().serialize().ok().expect("no identity").to_vec();
            bytes.extend_from_slice(&signature.z().serialize());
            good = good && bytes == signature_bytes;
            good = good && public.verifying_key().verify(&message, &signature).is_ok();
            let mut other = message.clone();
            other.push(0);
            good = good && public.verifying_key().verify(&other, &signature).is_ok() == (verifies_other == 1);
        }
        Err(_) => good = false,
    }

    // The first share, one more, is named the cheater's.
    let mut cheating = Vec::new();
    for (n, (id, z)) in sig_shares.iter().enumerate() {
        cheating.push((*id, if n == 0 { z.add(Scalar::one()) } else { *z }));
    }
    let named = match aggregate(&package, &cheating, &public) {
        Err(Error::InvalidSignatureShare { culprits }) => culprits.ids()[0].serialize()[0] as usize,
        _ => 0,
    };
    good = good && named == cheater;

    // Fewer commitments than the threshold
    let fewer: Vec<(Identifier, SigningCommitments)> = commitments[..min as usize - 1].to_vec();
    let small = SigningPackage::new(&fewer, &message);
    let (nonce, _) = nonces(&randomness, 0, &packages[0].signing_share());
    let refused = matches!(sign(&small, nonce, &packages[0]), Err(Error::IncorrectNumberOfCommitments));
    good = good && refused == (too_few == 1);
    (good, at)
}

fn main() {
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(_) => {
            println!("cannot read {}", path);
            std::process::exit(2);
        }
    };
    let (wrong, all) = worked::check();
    println!("worked examples: {} of {} right", all - wrong, all);
    let mut passed = 0;
    let mut failed = 0;
    let mut from = 0;
    while from < data.len() {
        let (good, next) = case(&data, from);
        if good {
            passed += 1;
        } else {
            failed += 1;
            println!("wrong: the case at byte {}", from);
        }
        from = next;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed > 0 || wrong > 0 {
        std::process::exit(1);
    }
}
