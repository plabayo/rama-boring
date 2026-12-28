//! Bindings to BoringSSL
//!
//! This crate provides a safe interface to the BoringSSL cryptography library.
//!
//! # Versioning
//!
//! ## Crate versioning
//!
//! The crate and all the related crates (FFI bindings, etc.) are released simultaneously and all
//! bumped to the same version disregard whether particular crate has any API changes or not.
//! However, semantic versioning guarantees still hold, as all the crate versions will be updated
//! based on the crate with most significant changes.
//!
//! ## BoringSSL version
//!
//! This crate statically links a pinned release of BoringSSL with Rama's patches.
//! Changes to the native revision are treated as breaking changes across the workspace.
//!
//! # Compilation and linking options
//!
//! Set `BORING_BSSL_SOURCE_PATH` to build a custom source tree, or
//! `BORING_BSSL_PATH` to use prebuilt libraries. Both must match Rama's native ABI.
//! Set `BORING_BSSL_INCLUDE_PATH` to the directory containing the matching
//! `openssl/` headers. Setting `BORING_BSSL_NO_LINK` to a nonempty value
//! skips building and linking the native libraries and requires the include
//! path or prebuilt path. The final application must supply the libraries.
//!
//! ## Native compiler warnings
//!
//! Bundled BoringSSL builds enable compiler warnings without treating them as errors.
//! Set `BORING_BSSL_WARNINGS_AS_ERRORS=1` to make native warnings fatal (as in this
//! repository's CI); unset it or set it to `0` for the default behavior. This does
//! not override warning flags supplied by the caller or affect prebuilt libraries.
//! Custom sources used with `BORING_BSSL_ASSUME_PATCHED` must include the warning
//! policy CMake patch for this setting to take effect.
//!
//! ## Linking with a C++ standard library
//!
//! Set `BORING_BSSL_RUST_CPPLIB` to override the target's default C++ library.
//!
//! ## TLS configuration
//!
//! Rama includes additional hybrid groups and legacy protocol controls in the
//! bundled build. Use explicit preferences for compatibility testing. Selecting
//! a compliance policy configures TLS parameters and does not establish FIPS
//! validation of the native module.

#[macro_use]
extern crate bitflags;
#[macro_use]
extern crate foreign_types;
extern crate libc;
extern crate rama_boring_sys as ffi;

#[cfg(test)]
extern crate hex;

use std::ffi::{c_long, c_void};
use std::num::NonZeroUsize;

#[doc(inline)]
pub use crate::ffi::init;

use crate::libc_types::c_int;

use crate::error::ErrorStack;

#[macro_use]
mod macros;

mod bio;
pub mod libc_types;
#[macro_use]
mod util;
pub mod aead;
pub mod aes;
pub mod asn1;
pub mod base64;
pub mod bn;
pub mod chacha;
pub mod conf;
pub mod crypto_buffer;
pub mod derive;
pub mod dh;
pub mod dsa;
pub mod ec;
pub mod ecdsa;
pub mod ed25519;
pub mod error;
pub mod ex_data;
pub mod hash;
pub mod hkdf;
pub mod hmac;
pub mod hpke;
pub mod memcmp;
#[macro_use]
mod unwind;
// pub mod mlkem; // TODO
pub mod nid;
pub mod pkcs12;
pub mod pkcs5;
pub mod pkey;
pub mod rand;
pub mod rsa;
pub mod sha;
pub mod sign;
pub mod slhdsa;
pub mod srtp;
pub mod ssl;
pub mod stack;
pub mod string;
pub mod symm;
pub mod version;
pub mod x25519;
pub mod x509;

fn cvt_p<T>(r: *mut T) -> Result<*mut T, ErrorStack> {
    if r.is_null() {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

fn cvt_0(r: usize) -> Result<(), ErrorStack> {
    if r == 0 {
        Err(ErrorStack::get())
    } else {
        Ok(())
    }
}

fn cvt_0i(r: c_int) -> Result<c_int, ErrorStack> {
    if r == 0 {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

fn cvt(r: c_int) -> Result<(), ErrorStack> {
    if r <= 0 {
        Err(ErrorStack::get())
    } else {
        Ok(())
    }
}

fn cvt_nz(r: c_int) -> Result<NonZeroUsize, ErrorStack> {
    usize::try_from(r)
        .ok()
        .and_then(NonZeroUsize::new)
        .ok_or_else(ErrorStack::get)
}

fn cvt_n(r: c_int) -> Result<c_int, ErrorStack> {
    if r < 0 {
        Err(ErrorStack::get())
    } else {
        Ok(r)
    }
}

fn try_int<F, T>(from: F) -> Result<T, ErrorStack>
where
    F: TryInto<T> + Send + Sync + Copy + 'static,
    T: Send + Sync + Copy + 'static,
{
    from.try_into()
        .map_err(|_| ErrorStack::internal_error_str("int overflow"))
}

unsafe extern "C" fn free_data_box<T>(
    _parent: *mut c_void,
    ptr: *mut c_void,
    _ad: *mut ffi::CRYPTO_EX_DATA,
    _idx: c_int,
    _argl: c_long,
    _argp: *mut c_void,
) {
    if !ptr.is_null() {
        // BoringSSL frees ex data from C: a panicking destructor must not unwind.
        unwind::drop_contained(Box::<T>::from_raw(ptr.cast::<T>()));
    }
}
