// Copyright 2026 The frost-ristretto255-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times a trusted dealer's 3 of 5, round one, round two, aggregation and verification of 1 KiB. This file also
// compiles against the Rust crate `frost-ristretto255`, through another `api`, with which it compares: see README.md.

use crate::api;
use std::hint::black_box;
use std::time::Instant;

fn line(name: &str, best: u64, rounds: u64) {
    let hundredths = best * 100 / rounds;
    println!("{:<44} {:>12}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

// The best of 9 runs of `rounds` calls.
macro_rules! time {
    ($name:expr, $rounds:expr, $body:expr) => {{
        let rounds: u64 = $rounds;
        let mut best = u64::MAX;
        for _ in 0..9 {
            let start = Instant::now();
            for _ in 0..rounds {
                $body;
            }
            best = best.min(start.elapsed().as_nanos() as u64);
        }
        line($name, best, rounds);
    }};
}

pub fn all() {
    let message = [9u8; 1024];
    let group = api::group(&message);
    let shares = api::shares(&group);
    let signature = api::aggregate(&group, &shares);
    assert!(api::verify(&group, &message, &signature));
    time!("deal 3 of 5", 200, {
        black_box(api::deal());
    });
    time!("round one: commit, one signer", 2_000, {
        black_box(api::commit(black_box(&group)));
    });
    time!("rounds one and two, one signer of 3", 1_000, {
        black_box(api::commit_and_sign(black_box(&group)));
    });
    time!("aggregate 3 shares, checked", 1_000, {
        black_box(api::aggregate(black_box(&group), black_box(&shares)));
    });
    time!("verify 1 KiB", 2_000, {
        assert!(api::verify(black_box(&group), black_box(&message), black_box(&signature)));
    });
}
