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

## Migrating to 0.10.0

This sync follows [Cloudflare boring through cc9175c0](https://github.com/cloudflare/boring/compare/bc01bd82...cc9175c0)
and pins [rama-0.3.7](https://github.com/plabayo/rama-boringssl/releases/tag/rama-0.3.7)
(Google BoringSSL 0.20261208.0, API 45). Rama also backports the
[X.509 path length fix](https://github.com/google/boringssl/commit/2f4ec20ed)
for constraints equal to the maximum value of a native `long`.

### TLS and Rust APIs

- Existing raw ClientHello controls remain available. Use `Tls13CipherList`
  for native TLS 1.3 preferences. An explicit raw client cipher list still
  determines the advertised bytes. The legacy `FIPS_202205` policy retains
  Rama's leading `P256Kyber768Draft00` group on contexts and connections.
- `SslCipherId` resolves native names for Rama's 3DES and AES-CBC suites.
  RC4 IDs remain available for wire configuration and debug output only.
  TLS 1.3 now rejects trailing data in CertificateRequest's
  `signature_algorithms` extension.
- If a TCP peer rejects early data, reconnect and decide whether to replay
  at the application layer. The TCP wrapper has no reset operation.
- Exhaustive matches on `aead::Algorithm` must handle `Aes128GcmSiv` and
  `Aes256GcmSiv`. The type parameter for stored values in `ex_data::Index`
  is now invariant. Setting ex-data panics on allocation failure and drops
  the value. `verify_mode` preserves unknown flag bits.
- Use `DsaRef::{p_opt, q_opt, g_opt}` and `EcGroupRef::generator_opt` when
  parameters may be absent. The original accessors panic on missing values.
  Use `Asn1StringRef::to_string` in place of deprecated `as_utf8`. Debug
  formatting uses the new conversion, which preserves embedded NULs.
- Fallible X.509 certificate, chain, client CA and store setters return an
  error on buffer-only contexts. `set_default_verify_paths` and
  `load_verify_locations` also return an error for shared stores.
  `cert_store_mut` still panics when exclusive access is unavailable.

### Native bindings

Rebuild native libraries and generated bindings together. `BORING_BSSL_NO_LINK`
requires matching patched headers via `BORING_BSSL_INCLUDE_PATH` or
`BORING_BSSL_PATH`. On Windows, import unrelated system declarations from
the platform SDK as the bindings now select OpenSSL headers and `timeval`.

- `ASN1_digest`, `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`, `X509V3_CTX_TEST`
  and `X509V3_set_ctx_test` have been removed.
- `ASN1_STRING_data` takes and returns const pointers.
  `X509_PUBKEY_get0_param` takes a const public key. Its outputs are borrowed.
- `EVP_MAX_MD_BLOCK_SIZE` increases from 136 to 168. Existing Rama NIDs
  retain their values, so `NID_alg_unsigned` and `NID_rdna_unsigned` are
  983 and 984 here (979 and 980 upstream). Use the generated constants.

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
