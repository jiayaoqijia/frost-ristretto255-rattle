<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">frost-ristretto255-rattle</h1>

<p align="center">
  <strong>FROST threshold Schnorr signatures on Ristretto255 (RFC 9591), with a proof that honest signers' shares verify</strong>
  <br />
  The Rust crate <a href="https://github.com/ZcashFoundation/frost"><code>frost-ristretto255</code></a> rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20frost--ristretto255%203.0.0-188%20cases-blue" alt="tested against frost-ristretto255 3.0.0: 188 cases" /></a>
  <a href="#what-the-proofs-rest-on"><img src="https://img.shields.io/badge/constant%20time-not%20proved-red" alt="constant time: not proved" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/ZcashFoundation/frost"><img src="https://img.shields.io/badge/port%20of-frost--ristretto255-dea584?logo=rust&amp;logoColor=white" alt="port of: frost-ristretto255" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and
> nobody has audited this code for security. The interface may change without notice.

> [!CAUTION]
> **Nothing is proved about time.** Dealing the shares, making the nonces and their commitments, and signing make no
> branch, early end or address that depends on the group key, the coefficients, a signing share, a nonce or the random
> bytes: that holds for the source, and the time of the compiled code is neither proved nor measured. Aggregating,
> verifying and the checks of shares see public values only, and multiply in variable time. **Nonces serve once:**
> `round2::sign` takes its `SigningNonces` by value, and they are neither `Copy` nor `Clone`, so a second signature
> with the same nonces doesn't compile.

> [!IMPORTANT]
> **Proved:** each function gives exactly what [`specs/Lib.antt`](frost_ristretto255/specs/Lib.antt) defines after
> RFC 9591, with frost-core's errors and in its order of checks: dealing with given coefficients, `SecretShare::verify`
> and `KeyPackage::try_from`, the nonces and commitments of round one from given random bytes, the binding factors,
> group commitment, Lagrange coefficients and challenge, `round2::sign`, `aggregate` with its search for the cheater,
> `verify_signature_share` and `VerifyingKey::verify`. **Theorems:** for any polynomial of t coefficients and any t or
> more signers with distinct identifiers below ℓ whose shares lie on it and whose commitments are honest, `aggregate`
> returns a signature that `verify` accepts with the group key; each honest share passes `verify_signature_share`; and
> every share that the dealer makes passes `SecretShare::verify`. They use the group law of the curve as a proved
> lemma, not as a hypothesis, and that ℓ is a prime, proved by a certificate. **Only tested:** that the bytes are the
> crate's, in 170 random signings of 2 to 5 of 3 to 7 and the 18 values of RFC 9591's worked example. **Missing:**
> distributed key generation, refreshing and repairing shares, rerandomized FROST, serde and the other ciphersuites.
> **Limits:** `generate_with_dealer`, `split` and `round1::commit` draw random bytes from the system and have no
> contract; maps are sorted vectors, not `BTreeMap`s; nothing is proved about time; see [Benchmarks](#benchmarks).

FROST (Flexible Round-Optimized Schnorr Threshold signatures, RFC 9591) lets any t of n holders of key shares make one
Schnorr signature for their group key in two rounds: each signer commits to two nonces, then answers with a share of
the signature, and a coordinator adds the shares up. This library has frost-ristretto255's trusted dealer, both
rounds, aggregation and verification, with the names of the Zcash Foundation's crates.

```rust
use frost_ristretto255::keys::{generate_with_dealer, KeyPackage};
use frost_ristretto255::{aggregate, round1, round2, SigningPackage};

let (shares, public) = generate_with_dealer(3, 2, None)?;            // 2 of 3, identifiers 1 to 3
let key = KeyPackage::try_from(share)?;                               // checks the share against the commitment
let (nonces, commitments) = round1::commit(&key.signing_share());     // nonces from getrandom
let package = SigningPackage::new(&all_commitments, message);
let z = round2::sign(&package, nonces, &key)?;                        // the nonces are moved, so used once
let signature = aggregate(&package, &all_shares, &public)?;          // names the cheater if a share is wrong
assert!(public.verifying_key().verify(message, &signature).is_ok());
```

| Claim | Basis |
|:--|:--|
| Dealing, round one, round two, aggregation and verification are RFC 9591's, with frost-core's errors | **Proved** |
| t or more honest signers' shares aggregate into a signature that verifies with the group key | **Proved**, as a theorem |
| An honest share passes `verify_signature_share`; a dealer's share passes `SecretShare::verify` | **Proved**, as theorems |
| ℓ, the order of Ristretto255, is a prime | **Proved**, by Pocklington certificates |
| Nothing reads or writes memory that it shouldn't, and no call with a contract panics | **Proved**, for every input |
| Keys, shares, commitments and signatures are the crate's, byte for byte | **Tested**, 188 cases |
| Nonces are used once | **By the type system**: `sign` moves them |
| Signing takes the same time for every share and nonce | **No claim**; the source has no secret branch |
| It is as fast as the Rust crate | See [Benchmarks](#benchmarks) |

**Related work.** FROST is by Chelsea Komlo and Ian Goldberg, and RFC 9591 by Deirdre Connolly, Chelsea Komlo, Ian
Goldberg and Christopher A. Wood. The Zcash Foundation's [book](https://frost.zfnd.org) describes the crates.

## Features

- **frost-ristretto255 3.0.0's interface**: `keys::generate_with_dealer`, `split`, `SecretShare`, `KeyPackage`,
  `PublicKeyPackage`, `round1::commit`, `SigningCommitments`, `SigningNonces`, `SigningPackage`, `round2::sign`,
  `aggregate`, `verify_signature_share`, `Signature`, `VerifyingKey::verify`, `Identifier`, and frost-core's `Error`.
- **The ciphersuite FROST(ristretto255, SHA-512)**, with the hashes H1 to H5 of RFC 9591, section 6.2.
- **Proved from a definition**, with the theorem of correctness for t or more honest signers.
- **No `unsafe`.** The one system call, for random bytes, is that of the copied getrandom-rattle.

## Quickstart

You need x86-64 Linux, gcc, Python 3, Rust and [Bazelisk](https://bazel.build/install/bazelisk), installed as `bazel`.
Rattle has no package manager and no binary release, so build its compiler from source first. That takes four to six
hours, needs [rustup](https://rustup.rs) and 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more. Then, from a folder that has the checkout `rattle` built in it:

```bash
git clone https://github.com/jiayaoqijia/frost-ristretto255-rattle.git
cd frost-ristretto255-rattle

# Check every proof, and run the example
bazel build //...
bazel run //example

# Write the test cases with the Rust crate, and replay them with the proved program
(cd tests/oracle && cargo run --release -- ../vectors/frost.txt)
bazel run //tests/vector_test -- $PWD/tests/vectors/frost.txt

# Time it, here and in Rust
bazel run //bench
(cd bench/rust && cargo run --release)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on the
definitions in [`frost_ristretto255/specs/Lib.antt`](frost_ristretto255/specs/Lib.antt), which follow RFC 9591 and
frost-core's order of checks, and on Ristretto255 as RFC 9496 defines it, in the copied package
[`ristretto`](ristretto). These are their main parts:

```
-- Round one: a nonce is H3 of 32 random bytes and the signing share; the commitments are the nonces times B
nonce_generate random secret = H3 (random ++ scalar_bytes secret)

-- The binding factor of a signer, from the group key, H4 of the message and H5 of the commitments
binding_prefix vk m cs = element_bytes vk ++ H4 m ++ H5 (commitments_bytes cs)
binding_factor prefix id = H1 (prefix ++ scalar_bytes id)
group_commitment prefix cs = join (hidings cs zero_spot) (bindings prefix cs zero_spot)

-- The Lagrange coefficient at 0: the product of the other identifiers over that of their differences
lagrange xs x = over order (numerator xs x) (denominator xs x)

-- Round two: z = d + e·ρ + λ·s·c
share_of d e rho lambda s c = add (add d (mul e rho)) (mul (mul lambda s) c)

-- Verifying: zB - cA - R is the identity
difference A c sig = join (join (times_base sig.z) (opposite (mult c A))) (opposite sig.R)
```

```mermaid
flowchart LR
    src["<b>frost_ristretto255/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>frost_ristretto255/specs</b><br/>RFC 9591, and the theorems"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>frost_ristretto255/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

A contract sees a scalar as a number below ℓ, an element as a point of the curve (`Spot`), an identifier as its
number, a map as a list of pairs sorted by identifier, and the packages as records of those.

| Function | Promise |
|:--|:--|
| `keys::split_with_coefficients` | `split`: frost-core's checks of the numbers, the identifiers and the coefficients, in its order; then the shares f(x) of the polynomial f = key + coefficients, the commitment of each coefficient times B, and the verifying shares f(x)·B |
| `SecretShare::verify`, `KeyPackage::try_from` | `Ok` exactly when f(x)·B is the sum of the commitments times the powers of x; else `InvalidSecretShare` or `MissingCommitment` |
| `round1::commit_with_randomness`, `nonce_generate` | `commit`: the nonces H3(random ‖ share) and their commitments |
| `signing::binding_prefix`, `binding_factor`, `group_commitment`, `challenge`, `lagrange` | Their spec, with `IdentityCommitment`, `IncorrectNumberOfIdentifiers`, `UnknownIdentifier` and `DuplicatedIdentifier` where frost-core gives them |
| `round2::sign` | `sign`: `IncorrectNumberOfCommitments`, `MissingCommitment`, `IncorrectCommitment`, the errors of the steps, or `Ok` with z = d + eρ + λsc |
| `aggregate` | `aggregate`: the checks of the shares and keys, then the signature (R, Σz) if it verifies, and else the first signer whose share fails, in `InvalidSignatureShare` |
| `verify_signature_share` | `Ok` exactly when zB = Rᵢ + λc·VSᵢ, after the same checks |
| `VerifyingKey::verify` | `Ok` exactly when zB − cA − R is the identity; `InvalidSignature` else |
| `Identifier`, `Scalar`, `Element`, `VerifyingKey` from and to bytes | Their encodings, with `MalformedIdentifier`, `MalformedScalar`, `MalformedElement` and `InvalidIdentityElement` |

The theorems are in [`specs/Lemmas/Correct.antt`](frost_ristretto255/specs/Lemmas/Correct.antt):

- **`honest-aggregates`** and **`honest-verifies`**: take a polynomial f of t coefficients, a signing package whose
  identifiers are distinct and below ℓ and number t or more, signers whose key packages hold f(x) and f(0)·B, whose
  commitments are their nonces times B, and who each sign. Then `aggregate` gives `Ok` with the signature (R, Σz),
  and `verify` accepts it with f(0)·B. The proof adds the shares up as ΣD + ρE + c·Σλᵢf(xᵢ), and Lagrange
  interpolation (`interpolates`) turns the last sum into f(0).
- **`honest-share`**: each such signer's share passes `verify_signature_share` with its verifying share f(x)·B.
- **`split-shares`** and **`dealer-share`**: every share that `split` makes passes `SecretShare::verify`, with its
  verifying share and the group key. This is Feldman's check.
- **`order-prime`** ([`specs/Lemmas/Order.antt`](frost_ristretto255/specs/Lemmas/Order.antt)): ℓ is a prime, which
  the Lagrange coefficients need.

The group law (associativity, inverses and mB + nB = (m + n)B) comes as a proved lemma of the copied Ed25519 package,
so no theorem here assumes it.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. Compare [`Lib.antt`](frost_ristretto255/specs/Lib.antt) with RFC 9591 and with frost-core's `lib.rs`,
  `keys.rs`, `round1.rs`, `round2.rs` and `signature.rs`.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.
- **The system's random bytes**, for `generate_with_dealer`, `split`, `SigningKey::new` and `round1::commit`: they
  have no contract, and draw from the package `getrandom`, a copy of
  [getrandom-rattle](https://github.com/jiayaoqijia/getrandom-rattle)'s.

**Nothing is proved about time, or about unforgeability.** A program can still end because it has no stack or heap
left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones; the proofs count the theorems of `specs/Lemmas`:

| Part | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| The package `frost_ristretto255`, new but for the polynomials and Shamir's lemmas from vsss-rs-rattle | 1,118 | 604 | 1,560 |
| `ristretto`: the field, points, scalars and Ristretto255 of schnorrkel-rattle, copied | 2,932 | 650 | 4,091 |
| `field` and `word`: arithmetic modulo a prime and 256-bit words, copied from vsss-rs-rattle | 931 | 296 | 2,656 |
| `sha512` and `getrandom`, copied | 379 | 277 | 1,523 |

Most of the work was in the theorem. The sum of the shares has to be split into the hiding nonces, the binding nonces
times their factors and the Lagrange sum, each as a fold over the package; the Lagrange sum equals f(0) by the
interpolation lemma of vsss-rs-rattle, once the coefficients that the code computes in Montgomery form are shown to be
the spec's. The code's proofs are mostly loop invariants: the sorted insert of the maps, Horner's rule, the products of
the Lagrange coefficient, and the search for the cheater.

## Design

Scalars are four 64-bit words below ℓ, from the copied Ristretto255 package. The Lagrange coefficient is computed in
the copied `field` package, in Montgomery form, with an inversion by Fermat. Elements are extended points, with a table
of multiples of B, read without secret addresses, for the public keys and commitments, and a variable-time
multiplication for verifying. A map is a vector of pairs sorted by identifier: `insert` and `from_pairs` do what
inserting into a `BTreeMap` does, so a contract sees the crate's order.

### What differs from the crate

- frost-core is generic over a `Ciphersuite`. Here there is one, FROST(ristretto255, SHA-512), and no generics.
- `BTreeMap<Identifier, _>` is a sorted `Vec<(Identifier, _)>`, built with `from_pairs` as the crate's maps are
  collected.
- `split_with_coefficients` takes the coefficients that `split` would draw, so that dealing has a contract;
  `round1::commit_with_randomness` does the same for the nonces. The crate keeps these internal.
- `Error::InvalidSignatureShare` keeps its culprits in a `Culprits` struct, which gives the list.
- Elements are compared by their encodings, as the crate's `==` does for Ristretto points.
- `SigningNonces` has no `Clone`, which the crate's has, so they cannot sign twice.
- The errors of distributed key generation and of repairing are in the enum, and nothing returns them.

## API

| Part | Available |
|:--|:--|
| `keys` | `generate_with_dealer`, `split`, `split_with_coefficients`, `SecretShare` (`new`, `verify`, accessors), `KeyPackage` (`try_from`, accessors), `PublicKeyPackage` (`new`, accessors), `SigningKey` (`new`, `from_scalar`, `verifying_key`), `VerifyingKey` (`serialize`, `deserialize`, `verify`), `evaluate_polynomial`, `evaluate_vss` |
| `round1` | `commit`, `commit_with_randomness`, `nonce_generate`, `SigningNonces`, `SigningCommitments` |
| `round2` | `sign`, `SignatureShare` |
| `signing` | `SigningPackage`, `Signature`, `binding_prefix`, `binding_factor`, `group_commitment`, `lagrange`, `challenge`, `aggregate`, `verify_signature_share` |
| `Identifier` | `try_from`, `serialize`, `deserialize` |
| `Scalar`, `Element` | Arithmetic, encodings, `is_identity` |
| `Error` | frost-core's variants, with `FieldError` and `GroupError` |

### What is missing

- Distributed key generation (`keys::dkg`), refreshing (`keys::refresh`) and repairing (`keys::repairable`) of shares.
- Rerandomized FROST, the other ciphersuites, and `Identifier::derive`.
- Serde, the crate's encodings of whole packages, and zeroizing.

## Use it with an AI model

[`skills/frost-ristretto255-rattle`](skills/frost-ristretto255-rattle/SKILL.md) is a skill for Claude Code and other
tools that read [Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what
each function promises, what the library doesn't promise, and how to use the contracts and the theorems in a proof. In
Claude Code:

```
/plugin marketplace add jiayaoqijia/frost-ristretto255-rattle
/plugin install frost-ristretto255-rattle@frost-ristretto255-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/frost-ristretto255-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Split a treasury key 3 of 5, collect two rounds from three signers, and prove that the coordinator's check accepts
> the aggregate when every signer is honest.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`frost_ristretto255/src`](frost_ristretto255/src) | The code, with its contracts: `keys.rt`, `round1.rt`, `round2.rt`, `signing.rt`, `map.rt`, `hash.rt`, `identifier.rt`, `scalar.rt`, `element.rt` |
| [`frost_ristretto255/specs`](frost_ristretto255/specs) | RFC 9591, Shamir's polynomials, and the theorems |
| [`frost_ristretto255/proofs`](frost_ristretto255/proofs) | The proofs |
| [`ristretto`](ristretto), [`field`](field), [`word`](word), [`sha512`](sha512), [`getrandom`](getrandom) | Ristretto255, arithmetic modulo a prime, words, SHA-512 and random bytes from Linux, with their proofs, copied |
| [`scripts`](scripts) | The script that wrote the certificate that ℓ is a prime |
| [`example`](example) | A small program, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes test cases with the Rust crate |
| [`tests/vector_test`](tests/vector_test) | The proved program that replays them, and RFC 9591's worked example |
| [`bench`](bench) | The benchmarks, here and in Rust |

## Tests

The proved program replays 170 signings that the Rust crate 3.0.0 made, 10 for each threshold of 2 to 5 of 3 to 7
shares, with 2 to 7 signers and messages of up to 39 bytes. The oracle gives the crate a generator that writes down
each byte it hands out, and the port gets the same bytes: the 64 of the key, those of the coefficients, and 32 for
each nonce. The group key, every verifying share, every signature share and the signature must be the crate's, byte
for byte; the signature must verify, and not for the message with a zero byte after it; with one share one too large,
`aggregate` must name that signer, as the crate does; and with one commitment fewer than the threshold, `sign` must
refuse with `IncorrectNumberOfCommitments`.

The same program checks the 18 values of RFC 9591's worked example for FROST(ristretto255, SHA-512), appendix E.2:
the group key, the three shares, both signers' nonces and commitments, their binding factors, their signature shares
and the signature. The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Thirteen planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time. For each,
the log of `bazel run //frost_ristretto255:frost_ristretto255.dev` shows a goal that stays open or a proof that fails:

- H1's tag is "rh0" instead of "rho"
- `Scalar::is_zero` forgets the top word
- Horner's rule in `evaluate_polynomial` multiplies before it adds
- `evaluate_vss` adds x to the power instead of multiplying
- `SecretShare::verify` refuses the shares that pass
- `split_with_coefficients` gives the group key as every verifying share
- round one's binding commitment commits to the hiding nonce
- `round2::sign` refuses exactly `min_signers` commitments
- `round2::sign` swaps the hiding and the binding nonce
- the group commitment adds the binding commitments in place of the hiding ones
- the Lagrange coefficient's denominator takes xᵢ − xⱼ instead of xⱼ − xᵢ
- `VerifyingKey::verify` adds R instead of subtracting it
- `aggregate` adds each share twice

The bug in Horner's rule first broke a hand-written answer by a name that went away, so it was planted again with that
answer removed, and the log shows the goal itself. The code without bugs built again afterwards, with exit status 0.

</details>

## Benchmarks

The lower the better. `Rust` is `frost-ristretto255` 3.0.0 with `curve25519-dalek` 4.1.3, built by rustc 1.97 with
LTO, and the last column has AVX2 for the whole program. Three of five signers sign 1 KiB.

| What | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| deal 3 of 5 | 281 µs | 343 µs | 336 µs |
| round one: commit, one signer | 62.9 µs | 75.7 µs | 75.9 µs |
| rounds one and two, one signer of three | 406 µs | 284 µs | 276 µs |
| aggregate three shares, with the check | 477 µs | 297 µs | 295 µs |
| verify | 152 µs | 128 µs | 131 µs |

**Dealing and round one are 1.2 times faster than the crate's, signing 1.4 times slower, aggregating 1.6 times and
verifying 1.2 times slower.** Dealing and the commitments multiply B by the table of the copied Ed25519 package. A
signer computes the binding factors and the group commitment of the whole package, as the crate does, with the
variable-time multiplication of ed25519-dalek-rattle, and its Lagrange coefficient inverts by Fermat's little theorem
in Montgomery form; aggregating does that and verifies. Where the time goes isn't measured.

These are the best of 9 runs, on a shared cloud machine (Intel Xeon at 2.2 GHz), so small differences mean little.
`bazel run //bench` and `cargo run --release` in `bench/rust` time the same source.

## FAQ

### Can I keep a real key in it?

Not yet. Nobody has audited this code, and nothing is proved about time.

### Does the theorem say that FROST is secure?

No. It says that honest signers always succeed: their shares pass every check and their signature verifies. That a
coalition of fewer than t can't forge is a matter of the discrete logarithm and of the hashes as random oracles, and
isn't proved here.

### Why are the maps vectors?

Rattle's standard library has no `BTreeMap` with contracts. A sorted vector with an insert that keeps the order gives
the crate's iteration order, which the binding factors' input and the sum of the shares depend on.

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `frost-ristretto255`
there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //frost_ristretto255:frost_ristretto255.dev` is faster than a
build and lists the goals that are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug in it, please report it
[privately](https://github.com/jiayaoqijia/frost-ristretto255-rattle/security/advisories/new), and not in a public
issue. [SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

frost-ristretto255-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use,
study, change and share it. If you distribute a program that contains it, that program has to be under a compatible
license, with its source.

The interface follows [`frost-core` and `frost-ristretto255`](https://github.com/ZcashFoundation/frost) by the Zcash
Foundation, under the MIT license or the Apache License 2.0. Their texts are in [`licenses`](licenses). The Zcash
Foundation has no part in this port. [THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
