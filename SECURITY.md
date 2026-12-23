# Security

**Don't use this library in production.** It is a research project, nobody has audited it, and only the newest commit on
`main` gets fixes.

**Nothing is proved about time.** Dealing, making the nonces and their commitments, and signing make no branch, early
end or address that depends on the group key, the coefficients, a signing share, a nonce or the random bytes: they
branch on lengths, identifiers and public values only. That holds for the source, and whether the compiled code takes
the same time for every secret is neither proved nor measured. Aggregating, verifying, the checks of shares and
decoding see public values only, and multiply in variable time.

**Nonces serve once.** `round2::sign` takes `SigningNonces` by value, and the type is neither `Copy` nor `Clone`, so a
program that signs twice with one pair of nonces doesn't compile. A program that saves the nonces' scalars elsewhere
can still reuse them, which gives the signing share away.

**Drawing random bytes has no contract.** `generate_with_dealer`, `split`, `SigningKey::new` and `round1::commit` draw
from getrandom and end the program if the system gives no random bytes. `split_with_coefficients` and
`commit_with_randomness` have the contracts.

## Report a bug

Please report security bugs [privately on GitHub](https://github.com/jiayaoqijia/frost-ristretto255-rattle/security/advisories/new),
and not in a public issue. Say which commit you used, and give the shares, the commitments, the message or the code
that shows the bug.

These count as security bugs:

- Undefined behaviour in a program that Rattle has verified, such as a read outside a slice.
- A result that breaks a function's contract, or keys, shares or signatures that differ from the Rust crate's.
- A share that `verify_signature_share` or `aggregate` accepts although the spec refuses it, or the reverse.
- A contract that is proved but says the wrong thing or too little, or a proof that rests on an axiom.

These are known, so they need no report:

- Anything about the time of the compiled code.
- The functions that draw random bytes have no contract, and the program ends if the system gives none.
- Unforgeability is not proved: the theorems are about honest signers.
- A program can end because it has no stack or heap left.

[RustSec](https://rustsec.org)'s advisory database has no advisory for the Rust crates `frost-core`,
`frost-ristretto255` or `frost-rerandomized` (looked up on 2026-12-23). It has two for `curve25519-dalek`, which the
crate builds on: RUSTSEC-2024-0344, a branch that the compiler may add to the subtraction of scalars, fixed in 4.1.3,
and RUSTSEC-2026-0620, wrong scalar multiplications in the AVX-512 backend, fixed in 5.1.0. This port shares no code
with either: its subtraction of scalars is its own, and it has no AVX-512 code. Whether the compiled port has branches
that the source doesn't is not checked, as above.

Bugs in the compiler, the proof checker or the standard library belong to
[Rattle](https://github.com/anthropics/rattle).
