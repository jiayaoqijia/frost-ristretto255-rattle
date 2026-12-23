# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crates `frost-core` and `frost-ristretto255`

[`frost-core` and `frost-ristretto255`](https://github.com/ZcashFoundation/frost) 3.0.0 are copyright 2019-2021 Zcash
Foundation, under the [MIT license](licenses/frost/LICENCE.MIT) or the [Apache License
2.0](licenses/frost/LICENSE.Apache-2.0). Their name doesn't endorse this project.

| Files | Follow |
|:--|:--|
| `frost_ristretto255/src/keys.rt`, `round1.rt`, `round2.rt`, `signing.rt`, `lib.rt`, `specs/Lib.antt` | The interface of the crates and what frost-core's `keys.rs`, `round1.rs`, `round2.rs`, `lib.rs`, `signature.rs` and `verifying_key.rs` do, with the order of their checks. The code is new |
| `frost_ristretto255/src/lib.rt` | The variants of frost-core's `Error`, `FieldError` and `GroupError` |
| `frost_ristretto255/src/hash.rt` | The context string and tags of frost-ristretto255's `lib.rs` |

`tests/oracle` and `bench/rust` depend on the crates, and `cargo` downloads them.

## schnorrkel-rattle

By the same author, under the GNU General Public License, version 3. The package `ristretto` is a copy of the package
`schnorrkel` of [schnorrkel-rattle](https://github.com/jiayaoqijia/schnorrkel-rattle/tree/14782ef) at commit `14782ef`:
its field, points, scalars, bytes, table and Ristretto255 (`src/field.rt`, `point.rt`, `scalar.rt`, `bytes.rt`,
`table.rt`, `ristretto.rt`), its specs and theorems of Ed25519, of the curve and of Ristretto255, and their proofs.
Its STROBE, Merlin, keys and signatures were removed. What changed:

- module paths, from `Rattle.schnorrkel` to `Rattle.ristretto`;
- the functions, constants and structs of the field, bytes and points made `pub` from `pub(crate)`, for FROST.

schnorrkel-rattle took these from [ed25519-dalek-rattle](https://github.com/jiayaoqijia/ed25519-dalek-rattle/tree/602484bb0d1e89a7610787eaef8ea68465e4aa1e)
at commit `602484b`, by the same author. That follows `ed25519-dalek` and `curve25519-dalek`, copyright (c) 2016-2021
isis agora lovecruft, (c) 2016-2021 Henry de Valence and (c) 2025-2026 The Beneficial AI Foundation, under the BSD
3-Clause license, in [`licenses/ed25519-dalek`](licenses/ed25519-dalek/LICENSE) and
[`licenses/curve25519-dalek`](licenses/curve25519-dalek/LICENSE), and RFC 8032 and RFC 9496, copyright (c) 2017 and
(c) 2023 IETF Trust and the persons identified as the document authors.

Its folder `sha512` is copied here as it is. It comes from `crypto/sha512` of
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/00ddabe19060a1f93ac50181524127a73b81368f/crypto/sha512)
at commit `00ddabe`, and follows OpenSSL's `crypto/sha/sha512.c`, copyright The OpenSSL Project Authors, under the
[Apache License 2.0](licenses/openssl/LICENSE).

## vsss-rs-rattle

By the same author, under the same license. From [vsss-rs-rattle](https://github.com/jiayaoqijia/vsss-rs-rattle/tree/f6588a7)
at commit `f6588a7`:

| Files here | From there | Changes |
|:--|:--|:--|
| `field` | `field` | None |
| `word` | `word` | `words`, the four words of a number, in `src/lib.rt`, with its proof |
| `frost_ristretto255/specs/Shamir.antt`, `specs/Lemmas/Polynomials.antt` | The polynomials of `vsss_rs/specs/Lib.antt` and `vsss_rs/specs/Lemmas/Polynomials.antt` | Module paths only |

vsss-rs-rattle follows the Rust crate `vsss-rs` by Michael Lodder, under the MIT license or the Apache License 2.0, in
[`licenses/vsss-rs`](licenses/vsss-rs). Its `field` and `word` came from evm-rattle and k256-rattle, by the same
author.

## getrandom-rattle

By the same author, under the same license. The folder `getrandom` is a copy of the one in
[getrandom-rattle](https://github.com/jiayaoqijia/getrandom-rattle/tree/5a11e8b94711c11a9ac114ee1e27a3f9c3dd82d0)
at commit `5a11e8b`, unchanged. It follows the Rust crate `getrandom`, under the MIT license or the Apache License 2.0,
in [`licenses/getrandom`](licenses/getrandom).

## RFC 9591

`frost_ristretto255/specs/Lib.antt` writes FROST(ristretto255, SHA-512) of [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591.html)
in AnTT, and `tests/vector_test/src/worked.rs` has the values of its appendix E.2, which frost-ristretto255's
`tests/helpers/vectors.json` also has. The RFC is copyright (c) 2024 IETF Trust and the persons identified as the
document authors.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
