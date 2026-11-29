# rama-boring

[![crates.io](https://img.shields.io/crates/v/rama-boring.svg)](https://crates.io/crates/rama-boring)

> Permanent fork, synced upstream, of <https://github.com/cloudflare/boring>, in function of [Rama](https://github.com/plabayo/rama).
>
> Please create issues via the rama repository @
> <https://github.com/plabayo/rama/issues>

BoringSSL bindings for the Rust programming language and TLS adapters for [tokio](https://github.com/tokio-rs/tokio).

## Documentation
 - Boring API: <https://docs.rs/rama-boring>
 - tokio TLS adapters: <https://docs.rs/rama-boring-tokio>
 - FFI bindings: <https://docs.rs/rama-boring-sys>

## Migrating to 0.9.0 and BoringSSL API 45

With default groups, a TLS 1.3 server prefers X25519MLKEM768, then the
X25519Kyber768Draft00 and X25519Kyber512Draft00 hybrids, before the
remaining groups in their existing order (X25519, MLKEM1024, P-256, P-384,
P-521). A client that offers a preferred hybrid without its key share may
receive a HelloRetryRequest. The default client advertises the same group and
key share lists as 0.8.0. Explicit server group lists and tiers use the
configured order, even when it matches the default client list.

TLS servers now prefer their own group order by default. Applications that
previously cleared `SslOptions::CIPHER_SERVER_PREFERENCE` to honor the
client's order can pass a single tier to `set_curve_preferences` on the
context builder or connection. Multiple tiers let the server rank groups
while respecting the client's order inside each tier. The option still
controls cipher selection for TLS 1.2 and earlier.

The X.509 verifier always prefers a valid path to a configured trust anchor.
`X509VerifyFlags::TRUSTED_FIRST` has value zero, so `contains(TRUSTED_FIRST)` always returns true. API 45 enables SHA-1 in its
default X.509 verification parameters. To reject SHA-1 certificate and CRL
signatures, clear `X509VerifyFlags::ALLOW_SHA1` on the initialized store
context before verifying. For TLS peers, enable `SslVerifyMode::PEER` and use
`SslContextBuilder::set_cert_verify_callback` to clear the flag on the
supplied store context, call its `verify_cert()`, and return that result,
failing closed on errors. TLS handshake signature schemes have separate
configuration.

Consumers of `rama-boring-sys` must compile against matching patched headers
and native libraries. The `EVP_HPKE_KEY` layout now holds an `EVP_PKEY`; use
the HPKE allocation, initialization and cleanup functions. The
`DIST_POINT_NAME` layout lost its cached `dpname` field. BoringSSL retired the
split-handshake handoff and handback protocol and the current-CRL diagnostic
getter. The vectorized AEAD functions lift their old 16-entry limit and the
`CRYPTO_IOVEC_MAX` constant is gone.

Rama retains its published group NIDs 971 and 973–976. In this build the new
`SLH_DSA_SHA2_128s`, `SLH_DSA_SHAKE_256f`, `SLH_DSA_SHA2_128s_WITH_SHA256`
and `alg_mtcProof` objects use NIDs 979–982. ASN.1 OIDs, names and TLS group
wire IDs are stable across these builds. Use those identifiers when
exchanging data with stock BoringSSL.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed under the terms of both the Apache License,
Version 2.0 and the MIT license without any additional terms or conditions.

## Accolades

The project is based on a [tokio-boring](https://github.com/cloudflare/boring)
which itself is based on a fork of [rust-openssl](https://github.com/sfackler/rust-openssl).
