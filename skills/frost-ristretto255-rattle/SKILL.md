---
name: frost-ristretto255-rattle
description: "Use frost-ristretto255-rattle, the FROST threshold Schnorr signatures on Ristretto255 (RFC 9591) of the crates frost-core and frost-ristretto255 3.0.0, with proofs, for Rattle. Use when Rattle code (.rt files) splits a key t of n with a trusted dealer, checks secret shares, runs FROST's two signing rounds, aggregates signature shares or finds a cheater, verifies FROST or Ristretto255 Schnorr signatures, ports Rust code that uses `frost-core` or `frost-ristretto255`, or when a proof has to say that honest signers' aggregate verifies."
license: GPL-3.0-only
---

# frost-ristretto255-rattle

A trusted dealer, both rounds of FROST, aggregation and verification, with the names of the Rust crates `frost-core`
and `frost-ristretto255` 3.0.0. Its contracts are proved, so your proofs can build on them.

Before you use it, know what it doesn't give:

- **Nothing is proved about time.** Dealing, the nonces and signing have no branch, early end or address that depends
  on secrets, in the source only. Aggregating and verifying see public values and multiply in variable time.
- **`generate_with_dealer`, `split`, `SigningKey::new` and `round1::commit` have no contract**, because they draw random
  bytes from the system. To prove things, call `split_with_coefficients` with the coefficients and
  `commit_with_randomness` with 32 random bytes for each nonce.
- **Nonces serve once.** `round2::sign` takes `SigningNonces` by value; they are neither `Copy` nor `Clone`.
- **Maps are sorted vectors**, `&[(Identifier, T)]`, where the crate has `BTreeMap`s. `SigningPackage::new` and
  `aggregate` sort what they get, as collecting into a `BTreeMap` would.
- **Not here:** distributed key generation, refresh, repair, rerandomized FROST, other ciphersuites, serde. Nothing
  proves unforgeability. This is research code that nobody has audited.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `frost-ristretto255-rattle`. If there is none, clone
   `https://github.com/jiayaoqijia/frost-ristretto255-rattle.git` beside the project. It needs no other repository.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "frost_ristretto255_rattle")
   local_path_override(module_name = "frost_ristretto255_rattle", path = "../frost-ristretto255-rattle")
   ```

3. Add `"@frost_ristretto255_rattle//frost_ristretto255"` to the `deps` of the target in `BUILD.bazel`, beside
   `"@rattle//library/std"`.

[`example`](../../example) is a whole program, and [`tests/vector_test`](../../tests/vector_test) replays signings with
fixed random bytes. Copy from them, since every build of the library checks them.

## Call it

```rattle
use frost_ristretto255::keys::{split_with_coefficients, KeyPackage, SecretShare, SigningKey};
use frost_ristretto255::round1::commit_with_randomness;
use frost_ristretto255::{aggregate, round2, Error, SigningPackage};

let key = SigningKey::from_scalar(secret).ok().expect("not zero");
let (shares, public) = split_with_coefficients(&key, &coefficients, 5, 3, None).ok().expect("3 of 5");
let kp = KeyPackage::try_from(share).ok().expect("passes");   // Err(InvalidSecretShare) if the dealer cheated
let (nonces, commitments) = commit_with_randomness(&kp.signing_share(), &hiding_random, &binding_random);
let package = SigningPackage::new(&all_commitments, &message);
let z = round2::sign(&package, nonces, &kp);                  // the nonces move here
match aggregate(&package, &all_shares, &public) {
    Ok(signature) => assert!(public.verifying_key().verify(&message, &signature).is_ok()),
    Err(Error::InvalidSignatureShare { culprits }) => { /* culprits.ids()[0] cheated */ }
    Err(_) => {}
}
```

`Error` has no `Debug`, so write `.ok().expect(..)` for `.expect(..)` on a `Result`.

## Prove with it

A contract sees a scalar or identifier as a number below ℓ, an `Element` as a point `Spot`, a map as `List (ℕ × T)`,
and the types as records of `Rattle.frost_ristretto255.specs`: `Share` (`identifier`, `signing_share`, `commitment`),
`Key` (`identifier`, `signing_share`, `verifying_share`, `verifying_key`, `min_signers`), `Public`
(`verifying_shares`, `verifying_key`, `min_signers`), `Nonces`, `Commitments`, `Package` (`commitments`, `message`)
and `Signature` (`R`, `z`). Import the words in a ghost block on lines of their own.

| After | The fact is |
|:--|:--|
| `split_with_coefficients(&key, &cs, max, min, ids)` | `result ≡ split key cs max min ids` |
| `share.verify()`, `KeyPackage::try_from(share)` | `verify_secret_share share`, `key_package share` |
| `commit_with_randomness(&s, &h, &b)` | `result.0 ≡ commit s h b` and `result.1 ≡ (commit s h b).commitments` |
| `SigningPackage::new(&cs, &m)` | `record { commitments = from_list [] cs; message = m }` |
| `round2::sign(&pkg, nonces, &key)` | `result ≡ sign pkg nonces key` |
| `aggregate(&pkg, &shares, &public)` | `result ≡ aggregate pkg (from_list [] shares) public` |
| `verify_signature_share(id, &vs, z, &pkg, &vk)` | `result ≡ verify_signature_share id z vs vk pkg` |
| `vk.verify(&m, &sig)` | `result ≡ verify vk m sig` |

The theorems in `Rattle.frost_ristretto255.specs.Lemmas.Correct`:

- `honest-aggregates`: with `h : Honest-signing f pkg N K` (t ≤ signers, distinct
  identifiers below ℓ, commitments that are the nonces times B, shares f(x), group key f(0)·B) and each signer's
  `sign … ≡ Ok (Z x)`, and a `Public` with that group key, `min_signers ≡ some (length f)` and a
  verifying share for each signer, `aggregate` gives `Ok (signature_of A pkg ss)`.
- `honest-verifies`: that signature passes `verify` with `times_base (eval order f 0)`.
- `honest-share`: an honest share passes `verify_signature_share`.
- `split-shares`, `dealer-share`: what the dealer makes passes `verify_secret_share`.

`bazel run //PACKAGE:NAME.dev` lists open goals; only `bazel build` exiting 0 is a verdict.
