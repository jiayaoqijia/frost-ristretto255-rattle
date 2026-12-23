// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// What the benchmark calls, with the port. The random bytes are fixed, as the oracle's are in the test.

use frost_ristretto255::keys::{split_with_coefficients, KeyPackage, PublicKeyPackage, SecretShare, SigningKey};
use frost_ristretto255::round1::{commit_with_randomness, SigningCommitments};
use frost_ristretto255::round2::{sign, SignatureShare};
use frost_ristretto255::{aggregate as join, Identifier, Scalar, Signature, SigningPackage};

pub struct Group {
    packages: Vec<KeyPackage>,
    public: PublicKeyPackage,
    package: SigningPackage,
}

fn scalar(n: u8) -> Scalar {
    Scalar::from_wide(&[n; 64])
}

pub fn deal() -> (Vec<(Identifier, SecretShare)>, PublicKeyPackage) {
    let key = SigningKey::from_scalar(scalar(3)).ok().expect("not zero");
    let coefficients = [scalar(4), scalar(5)];
    split_with_coefficients(&key, &coefficients, 5, 3, None).ok().expect("3 of 5")
}

pub fn group(message: &[u8]) -> Group {
    let (shares, public) = deal();
    let mut packages = Vec::new();
    let mut commitments = Vec::new();
    for i in 0..3 {
        let share = &shares[i].1;
        let copy = SecretShare::new(share.identifier(), share.signing_share(), share.commitment());
        let kp = KeyPackage::try_from(copy).ok().expect("the dealer's share passes");
        let (_, c) = commit_with_randomness(&kp.signing_share(), &[i as u8; 32], &[i as u8 + 10; 32]);
        commitments.push((kp.identifier(), c));
        packages.push(kp);
    }
    let package = SigningPackage::new(&commitments, message);
    Group { packages, public, package }
}

pub fn commit(g: &Group) -> SigningCommitments {
    commit_with_randomness(&g.packages[0].signing_share(), &[0u8; 32], &[10u8; 32]).1
}

pub fn commit_and_sign(g: &Group) -> SignatureShare {
    let (nonces, _) = commit_with_randomness(&g.packages[0].signing_share(), &[0u8; 32], &[10u8; 32]);
    sign(&g.package, nonces, &g.packages[0]).ok().expect("an honest share")
}

pub fn shares(g: &Group) -> Vec<(Identifier, SignatureShare)> {
    let mut out = Vec::new();
    for i in 0..3 {
        let kp = &g.packages[i];
        let (nonces, _) = commit_with_randomness(&kp.signing_share(), &[i as u8; 32], &[i as u8 + 10; 32]);
        out.push((kp.identifier(), sign(&g.package, nonces, kp).ok().expect("an honest share")));
    }
    out
}

pub fn aggregate(g: &Group, shares: &[(Identifier, SignatureShare)]) -> Signature {
    join(&g.package, shares, &g.public).ok().expect("honest shares")
}

pub fn verify(g: &Group, message: &[u8], signature: &Signature) -> bool {
    g.public.verifying_key().verify(message, signature).is_ok()
}
