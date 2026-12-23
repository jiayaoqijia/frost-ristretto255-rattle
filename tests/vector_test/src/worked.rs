// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// The worked example of RFC 9591, appendix E.2, FROST(ristretto255, SHA-512): 2 of 3, signed by 1 and 3. Each value
// that the appendix lists is made with the proved functions and compared.

use frost_ristretto255::keys::{split_with_coefficients, KeyPackage, SecretShare, SigningKey};
use frost_ristretto255::round1::commit_with_randomness;
use frost_ristretto255::round2::sign;
use frost_ristretto255::signing::{binding_factor, binding_prefix};
use frost_ristretto255::{aggregate, Scalar, SigningPackage};

fn digit(byte: u8) -> u8 {
    if byte < b'a' { byte - b'0' } else { byte - b'a' + 10 }
}

fn bytes(hex: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < hex.len() {
        out.push(digit(hex[i]) * 16 + digit(hex[i + 1]));
        i += 2;
    }
    out
}

fn array(hex: &[u8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    b.copy_from_slice(&bytes(hex));
    b
}

fn scalar(hex: &[u8]) -> Scalar {
    Scalar::from_canonical(&array(hex)).expect("below the order")
}

struct Count {
    wrong: usize,
    all: usize,
}

impl Count {
    fn see(&mut self, what: &str, good: bool) {
        self.all += 1;
        if !good {
            self.wrong += 1;
            println!("wrong: {}", what);
        }
    }
}

// How many are wrong, of how many
pub fn check() -> (usize, usize) {
    let mut count = Count { wrong: 0, all: 0 };
    let key = SigningKey::from_scalar(scalar(b"1b25a55e463cfd15cf14a5d3acc3d15053f08da49c8afcf3ab265f2ebc4f970b"))
        .ok()
        .expect("not zero");
    let coefficients = [scalar(b"410f8b744b19325891d73736923525a4f596c805d060dfb9c98009d34e3fec02")];
    let (shares, public) = split_with_coefficients(&key, &coefficients, 3, 2, None).ok().expect("2 of 3");
    let group_key = public.verifying_key();
    count.see("group key", group_key.serialize().ok().expect("no identity").to_vec()
        == bytes(b"e2a62f39eede11269e3bd5a7d97554f5ca384f9f6d3dd9c3c0d05083c7254f57"));
    let share_hex: [&[u8]; 3] = [
        b"5c3430d391552f6e60ecdc093ff9f6f4488756aa6cebdbad75a768010b8f830e",
        b"b06fc5eac20b4f6e1b271d9df2343d843e1e1fb03c4cbb673f2872d459ce6f01",
        b"f17e505f0e2581c6acfe54d3846a622834b5e7b50cad9a2109a97ba7a80d5c04",
    ];
    for i in 0..3 {
        count.see("participant share", shares[i].1.signing_share().serialize().to_vec() == bytes(share_hex[i]));
    }

    // Round one: signers 1 and 3
    let signers: [usize; 2] = [1, 3];
    let random: [[&[u8]; 2]; 2] = [
        [
            b"4366eff4b4676f97822998ec3e5af1388131bffa3db76e54ee19805f0e778f33",
            b"173a02012818fbb58ed70b2dc620bb22e2d144d8c3953479e213ed7323f0270a",
        ],
        [
            b"ca93286a68e79bd850839fd4fb4498fbee1bae3829f5dbd9e447860925e556cc",
            b"598dce485138d86ddecebb5c0cfa112ac114eb35fcded3cf69ad915c7abeb425",
        ],
    ];
    let made: [[&[u8]; 4]; 2] = [
        [
            b"b16f611649233ec528d20759e8cf828c12630a3b73996a643e59a5eda63c8b05",
            b"0cfb25a32975cc397e86509cdeb461d83d5021e4101c9554bd0b33b776645e09",
            b"4818a19481eddc359c299dc101a84820423fcbe4b08badfa78c24b4de56c022e",
            b"f6df3b1ca00c88b7688a6ebffd6eb2d81a3d1305342ec69cc24cb4558bc2b41b",
        ],
        [
            b"4388f2f9912a8d2af3e9a655ce20c4eeb4a8c31df626cf628996f770b156b104",
            b"c680e9639176fd17747a915864299a3ad8fbd85883271d85726f311c94ed0604",
            b"52554f07003db6c789b867872a762bbd5efc5fb699dc8213863369d66117142c",
            b"e0842fef27f9ccc38fbe93c73eb1f04d1de6c917b35aafffc8ffc7c02889cd70",
        ],
    ];
    let factors: [&[u8]; 2] = [
        b"812e62f8abce961bd9b3aabe36b6a00e7158611d6b5ccedec98119ae94a20d01",
        b"989e8cca0fbd75655f6eb77b010c45e4368c4fa912dbffb6c06798a42d91cd07",
    ];
    let sig_hex: [&[u8]; 2] = [
        b"1f5adbfd775a95ce4c95c7d81b3898d89bdce160adece3168b38dc9367a20502",
        b"34c974f623cd0b5563334afc2a395ee86c0638136d6cad74240478c13d4a2101",
    ];
    let mut packages = Vec::new();
    let mut nonces = Vec::new();
    let mut commitments = Vec::new();
    for n in 0..2 {
        let share = &shares[signers[n] - 1].1;
        let copy = SecretShare::new(share.identifier(), share.signing_share(), share.commitment());
        let kp = KeyPackage::try_from(copy).ok().expect("the dealer's share passes");
        let (nonce, commitment) = commit_with_randomness(&kp.signing_share(), &array(random[n][0]), &array(random[n][1]));
        count.see("hiding nonce", nonce.hiding().serialize().to_vec() == bytes(made[n][0]));
        count.see("binding nonce", nonce.binding().serialize().to_vec() == bytes(made[n][1]));
        count.see("hiding commitment", commitment.hiding().serialize().ok().expect("no identity").to_vec() == bytes(made[n][2]));
        count.see("binding commitment", commitment.binding().serialize().ok().expect("no identity").to_vec() == bytes(made[n][3]));
        commitments.push((kp.identifier(), commitment));
        nonces.push(nonce);
        packages.push(kp);
    }
    let message = bytes(b"74657374");
    let package = SigningPackage::new(&commitments, &message);
    match binding_prefix(&group_key, &message, &commitments) {
        Ok(prefix) => {
            for n in 0..2 {
                let rho = binding_factor(&prefix, packages[n].identifier());
                count.see("binding factor", rho.serialize().to_vec() == bytes(factors[n]));
            }
        }
        Err(_) => count.see("binding factor input", false),
    }

    // Round two, and the signature
    let mut sig_shares = Vec::new();
    let mut n = 0;
    for nonce in nonces {
        match sign(&package, nonce, &packages[n]) {
            Ok(z) => {
                count.see("signature share", z.serialize().to_vec() == bytes(sig_hex[n]));
                sig_shares.push((packages[n].identifier(), z));
            }
            Err(_) => count.see("signature share", false),
        }
        n += 1;
    }
    match aggregate(&package, &sig_shares, &public) {
        Ok(signature) => {
            let mut sig = signature.r().serialize().ok().expect("no identity").to_vec();
            sig.extend_from_slice(&signature.z().serialize());
            count.see("signature", sig == bytes(b"fa954853693068803615803a06e2c23a6228f7d6d6b442b72b26696aa776fe75532350f49b27a123b0c811d54671f6c008e319741a59918baf3c5455a5ec2603"));
            count.see("verifies", group_key.verify(&message, &signature).is_ok());
        }
        Err(_) => count.see("signature", false),
    }
    (count.wrong, count.all)
}
