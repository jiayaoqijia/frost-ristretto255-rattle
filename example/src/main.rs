// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// A trusted dealer splits a key 2 of 3; signers 1 and 3 sign a message in two rounds; the shares are aggregated and
// the signature verified with the group key, as with `frost-ristretto255`. Then signer 3 cheats, and is named.

use frost_ristretto255::keys::{generate_with_dealer, KeyPackage, SecretShare};
use frost_ristretto255::round1::commit;
use frost_ristretto255::round2::sign;
use frost_ristretto255::{aggregate, Error, Scalar, SigningPackage};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn main() {
    // The key and the coefficients come from getrandom.
    let (shares, public) = generate_with_dealer(3, 2, None).ok().expect("2 of 3");
    println!("group key: {}", hex(&public.verifying_key().serialize().ok().expect("no identity")));

    // Each signer checks its share against the dealer's commitment, and keeps a key package.
    let mut packages = Vec::new();
    for i in [0usize, 2] {
        let share = &shares[i].1;
        let copy = SecretShare::new(share.identifier(), share.signing_share(), share.commitment());
        packages.push(KeyPackage::try_from(copy).ok().expect("the dealer's share passes"));
    }

    // Round one: nonces from getrandom, and their commitments for the coordinator
    let (nonces_1, commitment_1) = commit(&packages[0].signing_share());
    let (nonces_3, commitment_3) = commit(&packages[1].signing_share());
    let message: [u8; 14] = *b"send 5 to Alan";
    let commitments = [(packages[0].identifier(), commitment_1), (packages[1].identifier(), commitment_3)];
    let package = SigningPackage::new(&commitments, &message);

    // Round two: the nonces are moved into `sign`, so that they serve only once.
    let z_1 = sign(&package, nonces_1, &packages[0]).ok().expect("signer 1");
    let z_3 = sign(&package, nonces_3, &packages[1]).ok().expect("signer 3");
    let signature = aggregate(&package, &[(packages[0].identifier(), z_1), (packages[1].identifier(), z_3)], &public)
        .ok()
        .expect("honest shares");
    let mut bytes = signature.r().serialize().ok().expect("no identity").to_vec();
    bytes.extend_from_slice(&signature.z().serialize());
    println!("signature: {}", hex(&bytes));
    println!("verifies: {}", public.verifying_key().verify(&message, &signature).is_ok());
    let other: [u8; 14] = *b"send 9 to Alan";
    println!("verifies for another message: {}", public.verifying_key().verify(&other, &signature).is_ok());

    // A wrong share: aggregate names its signer.
    let wrong = [(packages[0].identifier(), z_1), (packages[1].identifier(), z_3.add(Scalar::one()))];
    match aggregate(&package, &wrong, &public) {
        Err(Error::InvalidSignatureShare { culprits }) => {
            println!("cheater: signer {}", culprits.ids()[0].serialize()[0]);
        }
        _ => println!("no cheater found"),
    }
}
