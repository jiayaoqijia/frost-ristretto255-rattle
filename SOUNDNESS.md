# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

## What is proved

**Each function computes what [`frost_ristretto255/specs/Lib.antt`](frost_ristretto255/specs/Lib.antt) defines**, for
every input, with frost-core's errors in its order of checks:

- Keys (`src/keys.rt`): `split_with_coefficients`, `evaluate_polynomial`, `evaluate_vss`, `SecretShare::verify`,
  `KeyPackage::try_from`, and the keys as bytes.
- Round one (`src/round1.rt`): `nonce_generate` and `commit_with_randomness`.
- Round two (`src/round2.rt`): `sign`.
- Signing (`src/signing.rt`): the binding prefix and factors, the group commitment, the Lagrange coefficient, the
  challenge, `aggregate` with the search for the cheater, `verify_signature_share` and `VerifyingKey::verify`.
- The maps (`src/map.rt`): `insert` and `from_pairs` keep the list sorted as a `BTreeMap` would, and `get` and
  `contains` read it.
- The hashes (`src/hash.rt`): H1 to H5 of RFC 9591 on a SHA-512 proved against FIPS 180-4.

**Theorems**, in [`frost_ristretto255/specs/Lemmas`](frost_ristretto255/specs/Lemmas):

- `Correct.honest-aggregates` and `Correct.honest-verifies`: for a polynomial f of t coefficients and a package of t
  or more honest signers with distinct identifiers below ℓ, `aggregate` gives a signature, and `verify` accepts it
  with f(0)·B.
- `Correct.honest-share`: each such signer's share passes `verify_signature_share`.
- `Correct.split-shares` and `Correct.dealer-share`: each share that the dealer makes passes `SecretShare::verify`.
- `Order.order-prime`: ℓ is a prime, by Pocklington certificates that `scripts/certify.py` wrote.

The group law comes from the copied Ed25519 package, where it is proved; no theorem takes it as a hypothesis.

**The functions with contracts always end and never panic.** Those that draw random bytes end the program if the
system has none.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate in this repository uses `unsafe` or calls foreign code; the package `getrandom` makes the one system call,
  as getrandom-rattle's own pages say. None sets `proved = False`, lists modules as `unproved` or adds an axiom.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Are the keys, shares and signatures the crate's? | Tested only, in 170 signings and RFC 9591's 18 values |
| Can fewer than t signers forge a signature? | Not proved: that is a matter of the discrete logarithm and of the hashes as random oracles |
| Do `generate_with_dealer`, `split` and `commit` give what the spec says? | No contract, since they draw random bytes. They call the functions with a contract |
| Does the time depend on a share or a nonce? | Nothing is proved about time. The source has no secret branch |
| Distributed key generation, refreshing, repairing | Not here |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions.** If they said something other than RFC 9591 and frost-core, the code would compute that, and the
  proofs would hold. Against that, the theorems say what the definitions give, and the vector test compares the code
  with the Rust crate and with the RFC.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions of the language**: what that form means, the logic, and the contracts of the standard library.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
