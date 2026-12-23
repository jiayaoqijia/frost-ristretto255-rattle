// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// What the benchmark calls, with the Rust crate. Its random bytes come from a generator that repeats one byte.

use frost_ristretto255 as frost;
use frost::keys::{IdentifierList, KeyPackage, PublicKeyPackage, SecretShare, SigningShare};
use frost::round1::{SigningCommitments, SigningNonces};
use frost::round2::SignatureShare;
use frost::{Identifier, Signature, SigningKey, SigningPackage};
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;

struct Fixed(u8);

impl RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        u32::from_le_bytes([self.0; 4])
    }
    fn next_u64(&mut self) -> u64 {
        u64::from_le_bytes([self.0; 8])
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        dest.fill(self.0);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Fixed {}

pub struct Group {
    packages: Vec<KeyPackage>,
    public: PublicKeyPackage,
    package: SigningPackage,
}

fn nonces(share: &SigningShare, i: u8) -> (SigningNonces, SigningCommitments) {
    frost::round1::commit(share, &mut Fixed(i))
}

pub fn deal() -> (BTreeMap<Identifier, SecretShare>, PublicKeyPackage) {
    let key = SigningKey::deserialize(&[3u8; 32]).unwrap();
    frost::keys::split(&key, 5, 3, IdentifierList::Default, &mut Fixed(4)).unwrap()
}

pub fn group(message: &[u8]) -> Group {
    let (shares, public) = deal();
    let mut packages = Vec::new();
    let mut commitments = BTreeMap::new();
    for (i, share) in shares.values().take(3).enumerate() {
        let kp = KeyPackage::try_from(share.clone()).unwrap();
        let (_, c) = nonces(kp.signing_share(), i as u8);
        commitments.insert(*kp.identifier(), c);
        packages.push(kp);
    }
    let package = SigningPackage::new(commitments, message);
    Group { packages, public, package }
}

pub fn commit(g: &Group) -> SigningCommitments {
    nonces(g.packages[0].signing_share(), 0).1
}

pub fn commit_and_sign(g: &Group) -> SignatureShare {
    let (n, _) = nonces(g.packages[0].signing_share(), 0);
    frost::round2::sign(&g.package, &n, &g.packages[0]).unwrap()
}

pub fn shares(g: &Group) -> BTreeMap<Identifier, SignatureShare> {
    let mut out = BTreeMap::new();
    for (i, kp) in g.packages.iter().enumerate() {
        let (n, _) = nonces(kp.signing_share(), i as u8);
        out.insert(*kp.identifier(), frost::round2::sign(&g.package, &n, kp).unwrap());
    }
    out
}

pub fn aggregate(g: &Group, shares: &BTreeMap<Identifier, SignatureShare>) -> Signature {
    frost::aggregate(&g.package, shares, &g.public).unwrap()
}

pub fn verify(g: &Group, message: &[u8], signature: &Signature) -> bool {
    g.public.verifying_key().verify(message, signature).is_ok()
}
