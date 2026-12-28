use super::{SslContextBuilder, SslRef, TicketKeyCallbackResult};
use crate::error::ErrorStack;
use crate::ffi;
use crate::hash::MessageDigest;
use crate::hmac::HmacCtxRef;
use crate::symm::{Cipher, CipherCtxRef};

use openssl_macros::corresponds;
use std::marker::PhantomData;

/// A session ticket key name.
pub type TicketKeyName = [u8; ffi::SSL_TICKET_KEY_NAME_LEN as usize];

/// A session ticket initialization vector.
pub type TicketKeyIv = crate::symm::CipherIv;

/// A cipher supported by the session ticket key handler.
///
/// The handler uses BoringSSL's cipher-and-HMAC session ticket format, which encrypts tickets
/// separately from authenticating them with an HMAC. AEAD ciphers require the `SSL_TICKET_AEAD_METHOD`
/// interface instead.
#[non_exhaustive]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TicketCipher {
    /// AES-128-CBC.
    Aes128Cbc,
    /// AES-192-CBC.
    Aes192Cbc,
    /// AES-256-CBC.
    Aes256Cbc,
}

impl TicketCipher {
    fn cipher(self) -> Cipher {
        match self {
            Self::Aes128Cbc => Cipher::aes_128_cbc(),
            Self::Aes192Cbc => Cipher::aes_192_cbc(),
            Self::Aes256Cbc => Cipher::aes_256_cbc(),
        }
    }
}
/// A cipher context supplied when encrypting a new ticket.
pub struct TicketEncryptCipherCtx<'a> {
    ctx: &'a mut CipherCtxRef,
    iv: &'a mut TicketKeyIv,
}

impl<'a> TicketEncryptCipherCtx<'a> {
    /// Binds the key name, generates a fresh IV, and configures the context for ticket encryption.
    pub fn init(
        self,
        key_name: TicketKeyName,
        cipher: TicketCipher,
        key: &[u8],
    ) -> Result<TicketEncryptCipherReady<'a>, ErrorStack> {
        crate::rand::rand_bytes(self.iv)?;
        let cipher = cipher.cipher();
        self.ctx.init_encrypt(&cipher, key, self.iv)?;
        Ok(TicketEncryptCipherReady {
            key_name,
            ctx: PhantomData,
        })
    }
}

/// A cipher context supplied when decrypting a ticket.
pub struct TicketDecryptCipherCtx<'a> {
    ctx: &'a mut CipherCtxRef,
    iv: &'a TicketKeyIv,
}

impl<'a> TicketDecryptCipherCtx<'a> {
    /// Configures the context for ticket decryption.
    pub fn init(
        self,
        cipher: TicketCipher,
        key: &[u8],
    ) -> Result<TicketDecryptCipherReady<'a>, ErrorStack> {
        let cipher = cipher.cipher();
        self.ctx.init_decrypt(&cipher, key, self.iv)?;
        Ok(TicketDecryptCipherReady(PhantomData))
    }
}

/// An HMAC context supplied to a ticket key handler.
pub struct TicketHmacCtx<'a>(&'a mut HmacCtxRef);

impl<'a> TicketHmacCtx<'a> {
    fn new(ctx: &'a mut HmacCtxRef) -> Self {
        Self(ctx)
    }

    /// Configures the context with a key and digest.
    pub fn init(
        self,
        key: &[u8],
        digest: &MessageDigest,
    ) -> Result<TicketHmacReady<'a>, ErrorStack> {
        self.0.init(key, digest)?;
        Ok(TicketHmacReady(PhantomData))
    }
}

/// Proof that a ticket encryption context was configured successfully with a bound key name.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketEncryptCipherReady<'a> {
    key_name: TicketKeyName,
    ctx: PhantomData<&'a mut CipherCtxRef>,
}

impl TicketEncryptCipherReady<'_> {
    fn key_name(&self) -> TicketKeyName {
        self.key_name
    }
}

/// Proof that a ticket decryption context was configured successfully.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketDecryptCipherReady<'a>(PhantomData<&'a mut CipherCtxRef>);

/// Proof that a ticket HMAC context was configured successfully.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct TicketHmacReady<'a>(PhantomData<&'a mut HmacCtxRef>);

/// A ticket operation supplied to a ticket key handler.
pub enum TicketKeyOperation<'a> {
    /// Issue a new ticket.
    Encrypt {
        /// The ticket encryption context.
        cipher: TicketEncryptCipherCtx<'a>,
    },

    /// Accept a ticket supplied by the peer.
    Decrypt {
        /// The key name read from the ticket.
        key_name: &'a TicketKeyName,
        /// The ticket decryption context.
        cipher: TicketDecryptCipherCtx<'a>,
    },
}

/// The outcome of a ticket key handler.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TicketKeyOutcome<'a> {
    /// Decline to issue or accept the ticket.
    Decline,

    /// Issue a new ticket using the configured contexts and bound key name.
    Issue {
        /// The configured ticket encryption context with its bound key name.
        cipher: TicketEncryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },

    /// Accept the presented ticket using the configured contexts.
    Accept {
        /// The configured ticket decryption context.
        cipher: TicketDecryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },

    /// Accept the presented ticket and issue a replacement.
    Renew {
        /// The configured ticket decryption context.
        cipher: TicketDecryptCipherReady<'a>,
        /// The configured ticket HMAC context.
        hmac: TicketHmacReady<'a>,
    },
}

impl SslContextBuilder {
    /// Configures a session ticket key handler for session resumption.
    ///
    /// The handler must bind a key name when configuring the encryption context. It must configure
    /// the supplied cipher and HMAC contexts before issuing, accepting, or renewing a ticket. The
    /// proof required by those outcomes is only produced after both contexts have been configured
    /// successfully. Returning an error adds it to the BoringSSL error queue and aborts the
    /// handshake.
    ///
    /// Session ticket keys must be regularly rotated for forward secrecy. A fresh IV is generated
    /// automatically when the ticket encryption context is configured.
    ///
    /// # Errors
    ///
    /// Returns an error if this context does not support X.509 certificates.
    #[corresponds(SSL_CTX_set_tlsext_ticket_key_cb)]
    pub fn set_ticket_key_handler<F>(&mut self, handler: F) -> Result<(), ErrorStack>
    where
        F: for<'a> Fn(
                &SslRef,
                TicketHmacCtx<'a>,
                TicketKeyOperation<'a>,
            ) -> Result<TicketKeyOutcome<'a>, ErrorStack>
            + 'static
            + Sync
            + Send,
    {
        self.ctx.try_check_x509()?;

        // SAFETY: the callback returns success only with the operation's
        // private ready tokens. The higher-ranked invocation lifetime prevents
        // reuse across calls. Only AES-CBC with a fresh encryption IV and
        // initialized HMAC can issue a ticket. The existing trampoline
        // contains panics and the handler cannot retain its borrowed inputs.
        unsafe {
            self.set_ticket_key_callback(move |ssl, key_name, iv, cipher, hmac, encrypt| {
                let operation = if encrypt {
                    TicketKeyOperation::Encrypt {
                        cipher: TicketEncryptCipherCtx { ctx: cipher, iv },
                    }
                } else {
                    TicketKeyOperation::Decrypt {
                        key_name: &*key_name,
                        cipher: TicketDecryptCipherCtx {
                            ctx: cipher,
                            iv: &*iv,
                        },
                    }
                };

                match handler(ssl, TicketHmacCtx::new(hmac), operation) {
                    Err(error) => {
                        error.put();
                        TicketKeyCallbackResult::Error
                    }
                    Ok(TicketKeyOutcome::Decline) => TicketKeyCallbackResult::Noop,
                    Ok(TicketKeyOutcome::Issue { cipher, .. }) => {
                        *key_name = cipher.key_name();
                        TicketKeyCallbackResult::Success
                    }
                    Ok(TicketKeyOutcome::Accept { .. }) => TicketKeyCallbackResult::Success,
                    Ok(TicketKeyOutcome::Renew { .. }) => {
                        TicketKeyCallbackResult::DecryptSuccessRenew
                    }
                }
            });
        }

        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_ciphers_use_aes_cbc() {
        for (ticket_cipher, cipher) in [
            (TicketCipher::Aes128Cbc, Cipher::aes_128_cbc()),
            (TicketCipher::Aes192Cbc, Cipher::aes_192_cbc()),
            (TicketCipher::Aes256Cbc, Cipher::aes_256_cbc()),
        ] {
            assert_eq!(ticket_cipher.cipher(), cipher);
        }
    }
}
