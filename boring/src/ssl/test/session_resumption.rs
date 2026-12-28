use super::server::Server;
use crate::ssl::test::MessageDigest;
use crate::ssl::HmacCtxRef;
use crate::ssl::SslRef;
use crate::ssl::SslSession;
use crate::ssl::SslSessionCacheMode;
use crate::ssl::TicketKeyCallbackResult;
use crate::symm::Cipher;
use crate::symm::CipherCtxRef;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;

static SUCCESS_ENCRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static SUCCESS_DECRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static NOOP_ENCRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);
static NOOP_DECRYPTION_CALLED_BACK: AtomicU8 = AtomicU8::new(0);

#[test]
fn resume_session() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
}

#[test]
fn custom_callback_success() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    unsafe {
        server
            .ctx()
            .set_ticket_key_callback(test_success_tickey_key_callback);
    };
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(SUCCESS_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 2);
    assert_eq!(SUCCESS_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 0);
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
    assert_eq!(SUCCESS_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 4);
    assert_eq!(SUCCESS_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 1);
}

#[test]
fn custom_callback_unrecognized_decryption_ticket() {
    static SESSION_TICKET: OnceLock<SslSession> = OnceLock::new();
    static NST_RECIEVED_COUNT: AtomicU8 = AtomicU8::new(0);

    let mut server = Server::builder();
    server.expected_connections_count(2);
    unsafe {
        server
            .ctx()
            .set_ticket_key_callback(test_noop_tickey_key_callback);
    };
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_new_session_callback(|_, session| {
        NST_RECIEVED_COUNT.fetch_add(1, Ordering::SeqCst);
        // The server sends multiple session tickets but we only care to retrieve one.
        let _ = SESSION_TICKET.set(session);
    });
    let ssl_stream = client.connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert!(SESSION_TICKET.get().is_some());
    assert_eq!(NOOP_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 2);
    assert_eq!(NOOP_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 0);
    assert_eq!(NST_RECIEVED_COUNT.load(Ordering::SeqCst), 2);

    // Retrieve the session ticket
    let session_ticket = SESSION_TICKET.get().unwrap();

    // Attempt to resume the connection using the session ticket
    let client_2 = server.client();
    let mut ssl_builder = client_2.build().builder();
    unsafe { ssl_builder.ssl().set_session(session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    // Second connection was NOT resumed due to TicketKeyCallbackResult::Noop on decryption
    assert!(!ssl_stream_2.ssl().session_reused());
    assert_eq!(NOOP_ENCRYPTION_CALLED_BACK.load(Ordering::SeqCst), 4);
    assert_eq!(NOOP_DECRYPTION_CALLED_BACK.load(Ordering::SeqCst), 1);
}

// Successfully return a session ticket in encryption mode but return a
// TicketKeyCallbackResult::Noop in decryption mode.
fn test_noop_tickey_key_callback(
    _ssl: &SslRef,
    key_name: &mut [u8; 16],
    iv: &mut [u8; ffi::EVP_MAX_IV_LENGTH as usize],
    evp_ctx: &mut CipherCtxRef,
    hmac_ctx: &mut HmacCtxRef,
    encrypt: bool,
) -> TicketKeyCallbackResult {
    // These should only be used for testing purposes.
    const TEST_KEY_NAME: [u8; 16] = [5; 16];
    const TEST_CBC_IV: [u8; ffi::EVP_MAX_IV_LENGTH as usize] = [1; ffi::EVP_MAX_IV_LENGTH as usize];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    let digest = MessageDigest::sha256();
    let cipher = Cipher::aes_128_cbc();

    if encrypt {
        NOOP_ENCRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Ensure key_name and iv are initialized and set test values.
        assert_eq!(key_name, &[0; 16]);
        assert_eq!(iv, &[0; 16]);
        key_name.copy_from_slice(&TEST_KEY_NAME);
        iv.copy_from_slice(&TEST_CBC_IV);

        // Set the encryption context.
        evp_ctx
            .init_encrypt(&cipher, &TEST_AES_128_CBC_KEY, &TEST_CBC_IV)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();

        TicketKeyCallbackResult::Success
    } else {
        NOOP_DECRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Check key_name matches.
        assert_eq!(key_name, &TEST_KEY_NAME);

        TicketKeyCallbackResult::Noop
    }
}

// Custom callback to encrypt and decrypt session tickets
fn test_success_tickey_key_callback(
    _ssl: &SslRef,
    key_name: &mut [u8; 16],
    iv: &mut [u8; ffi::EVP_MAX_IV_LENGTH as usize],
    evp_ctx: &mut CipherCtxRef,
    hmac_ctx: &mut HmacCtxRef,
    encrypt: bool,
) -> TicketKeyCallbackResult {
    // These should only be used for testing purposes.
    const TEST_KEY_NAME: [u8; 16] = [5; 16];
    const TEST_CBC_IV: [u8; ffi::EVP_MAX_IV_LENGTH as usize] = [1; ffi::EVP_MAX_IV_LENGTH as usize];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    let digest = MessageDigest::sha256();
    let cipher = Cipher::aes_128_cbc();

    if encrypt {
        SUCCESS_ENCRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Ensure key_name and iv are initialized and set test values.
        assert_eq!(key_name, &[0; 16]);
        assert_eq!(iv, &[0; 16]);
        key_name.copy_from_slice(&TEST_KEY_NAME);
        iv.copy_from_slice(&TEST_CBC_IV);

        // Set the encryption context.
        evp_ctx
            .init_encrypt(&cipher, &TEST_AES_128_CBC_KEY, &TEST_CBC_IV)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();
    } else {
        SUCCESS_DECRYPTION_CALLED_BACK.fetch_add(1, Ordering::SeqCst);

        // Check key_name matches.
        assert_eq!(key_name, &TEST_KEY_NAME);

        // Set the decryption context.
        evp_ctx
            .init_decrypt(&cipher, &TEST_AES_128_CBC_KEY, iv)
            .unwrap();

        // Set the hmac context.
        hmac_ctx.init(&TEST_HMAC_KEY, &digest).unwrap();
    }

    TicketKeyCallbackResult::Success
}

// Fixed test-only keys. Captures deliberately share a closure type across contexts.
fn install_routing_ticket_callback(
    ctx: &mut crate::ssl::SslContextBuilder,
    calls: std::sync::Arc<[std::sync::atomic::AtomicUsize; 2]>,
    key: u8,
) {
    unsafe {
        ctx.set_ticket_key_callback(move |_, name, iv, cipher_ctx, hmac_ctx, encrypt| {
            calls[usize::from(!encrypt)].fetch_add(1, Ordering::SeqCst);
            if encrypt {
                *name = [key; 16];
                *iv = [1; 16];
            } else if *name != [key; 16] {
                return TicketKeyCallbackResult::Noop;
            }
            let cipher = Cipher::aes_128_cbc();
            let result = if encrypt {
                cipher_ctx.init_encrypt(&cipher, &[key; 16], iv)
            } else {
                cipher_ctx.init_decrypt(&cipher, &[key; 16], iv)
            };
            if result.is_err() || hmac_ctx.init(&[key; 32], &MessageDigest::sha256()).is_err() {
                return TicketKeyCallbackResult::Error;
            }
            TicketKeyCallbackResult::Success
        });
    }
}

#[test]
fn routed_tickets_use_original_context_for_issuance_and_resumption() {
    use crate::ssl::{SslContext, SslFiletype, SslMethod, SslVersion};
    use std::sync::{atomic::AtomicUsize, Arc, Mutex};
    for version in [SslVersion::TLS1_2, SslVersion::TLS1_3] {
        for different_instance in [false, true] {
            let original = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
            let routed_calls = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
            let routes = Arc::new(AtomicUsize::new(0));
            let count = routes.clone();
            let mut routed = SslContext::builder(SslMethod::tls()).unwrap();
            routed.set_certificate_chain_file("test/cert.pem").unwrap();
            routed
                .set_private_key_file("test/key.pem", SslFiletype::PEM)
                .unwrap();
            routed.set_session_id_context(b"routed").unwrap();
            if different_instance {
                install_routing_ticket_callback(&mut routed, routed_calls.clone(), 7);
            }
            let routed = routed.build();
            let mut server = Server::builder();
            server.expected_connections_count(2);
            server.ctx().set_min_proto_version(Some(version)).unwrap();
            server.ctx().set_max_proto_version(Some(version)).unwrap();
            install_routing_ticket_callback(server.ctx(), original.clone(), 5);
            server.ctx().set_servername_callback(move |ssl, _| {
                count.fetch_add(1, Ordering::SeqCst);
                ssl.set_ssl_context(&routed)
                    .map_err(|_| crate::ssl::SniError::ALERT_FATAL)
            });
            let server = server.build();
            let session = Arc::new(Mutex::new(None));
            let captured = session.clone();
            let mut client = server.client();
            client
                .ctx()
                .set_session_cache_mode(SslSessionCacheMode::CLIENT);
            client.ctx().set_new_session_callback(move |_, session| {
                *captured.lock().unwrap() = Some(session);
            });
            let client = client.build();
            let mut first = client.builder();
            first.ssl().set_hostname("localhost").unwrap();
            let first = first.connect();
            assert!(!first.ssl().session_reused());
            drop(first);
            let ticket = session.lock().unwrap().take().expect("no ticket received");
            let mut second = client.builder();
            second.ssl().set_hostname("localhost").unwrap();
            // The session was obtained with this same client context and server.
            unsafe {
                second.ssl().set_session(&ticket).unwrap();
            }
            let second = second.connect();
            assert!(second.ssl().session_reused(), "version={version:?}");
            assert_eq!(routes.load(Ordering::SeqCst), 2);
            assert!(original[0].load(Ordering::SeqCst) > 0);
            assert_eq!(original[1].load(Ordering::SeqCst), 1);
            assert_eq!(routed_calls[0].load(Ordering::SeqCst), 0);
            assert_eq!(routed_calls[1].load(Ordering::SeqCst), 0);
        }
    }
}

use crate::error::ErrorStack;
use crate::ssl::{
    HandshakeError, SslContext, SslMethod, SslVersion, TicketCipher, TicketHmacCtx, TicketKeyName,
    TicketKeyOperation, TicketKeyOutcome,
};
use std::sync::{Arc, Mutex};
#[test]
fn ticket_key_handler_accepts_and_renews() {
    #[derive(Default)]
    struct ClientState {
        session_ticket: Option<SslSession>,
        received_count: u8,
    }

    let handler_state = Arc::new(Mutex::new(TicketKeyHandlerState::default()));
    let handler_state_index =
        SslContext::new_ex_index::<Arc<Mutex<TicketKeyHandlerState>>>().unwrap();
    let client_state = Arc::new(Mutex::new(ClientState::default()));

    let mut server = Server::builder();
    server.expected_connections_count(3);
    server
        .ctx()
        .set_ex_data(handler_state_index, handler_state.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, hmac_ctx, operation| {
            let session_ctx = ssl.ssl_context();
            let state = session_ctx.ex_data(handler_state_index).unwrap();
            test_ticket_key_handler(state, hmac_ctx, operation)
        })
        .unwrap();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let callback_state = client_state.clone();
    client.ctx().set_new_session_callback(move |_, session| {
        let mut state = callback_state.lock().unwrap();
        state.received_count += 1;
        state.session_ticket.get_or_insert(session);
    });
    let client = client.build();
    let ssl_stream = client.builder().connect();

    assert!(!ssl_stream.ssl().session_reused());
    let session_ticket = {
        let state = client_state.lock().unwrap();
        assert_eq!(state.received_count, 2);
        state.session_ticket.clone().unwrap()
    };
    {
        let state = handler_state.lock().unwrap();
        assert_eq!(state.encryption_count, 2);
        assert_eq!(state.decryption_count, 0);
    }

    let mut ssl_builder = client.builder();
    // SAFETY: this exact client context produced the ticket above.
    unsafe { ssl_builder.ssl().set_session(&session_ticket).unwrap() };
    let ssl_stream_2 = ssl_builder.connect();

    assert!(ssl_stream_2.ssl().session_reused());
    {
        let state = handler_state.lock().unwrap();
        assert_eq!(state.encryption_count, 4);
        assert_eq!(state.decryption_count, 1);
    }

    let mut ssl_builder = client.builder();
    // SAFETY: this exact client context produced the ticket above.
    unsafe { ssl_builder.ssl().set_session(&session_ticket).unwrap() };
    let ssl_stream_3 = ssl_builder.connect();

    assert!(ssl_stream_3.ssl().session_reused());
    let state = handler_state.lock().unwrap();
    assert_eq!(state.encryption_count, 6);
    assert_eq!(state.decryption_count, 2);
}

#[test]
fn ticket_key_handler_declines_encryption() {
    let handler_count = Arc::new(Mutex::new(0));
    let handler_count_index = SslContext::new_ex_index::<Arc<Mutex<u8>>>().unwrap();
    let ticket_count = Arc::new(Mutex::new(0));

    let mut server = Server::builder();
    server
        .ctx()
        .set_ex_data(handler_count_index, handler_count.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, _, operation| {
            assert!(matches!(operation, TicketKeyOperation::Encrypt { .. }));
            let session_ctx = ssl.ssl_context();
            let count = session_ctx.ex_data(handler_count_index).unwrap();
            *count.lock().unwrap() += 1;
            Ok(TicketKeyOutcome::Decline)
        })
        .unwrap();
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    let callback_count = ticket_count.clone();
    client.ctx().set_new_session_callback(move |_, _| {
        *callback_count.lock().unwrap() += 1;
    });
    let client = client.build();
    let ssl_stream = client.builder().connect();

    assert!(!ssl_stream.ssl().session_reused());
    assert_eq!(*handler_count.lock().unwrap(), 2);
    assert_eq!(*ticket_count.lock().unwrap(), 0);
}

#[test]
fn ticket_key_handler_error_aborts_handshake() {
    const ERROR_MESSAGE: &str = "ticket key handler failure";

    let handler_count = Arc::new(Mutex::new(0));
    let handler_count_index = SslContext::new_ex_index::<Arc<Mutex<u8>>>().unwrap();

    let mut server = Server::builder();
    server
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    server
        .ctx()
        .set_ex_data(handler_count_index, handler_count.clone());
    server
        .ctx()
        .set_ticket_key_handler(move |ssl, _, _| {
            let session_ctx = ssl.ssl_context();
            let count = session_ctx.ex_data(handler_count_index).unwrap();
            *count.lock().unwrap() += 1;
            Err(ErrorStack::internal_error_str(ERROR_MESSAGE))
        })
        .unwrap();
    server.err_cb(|error| {
        let HandshakeError::Failure(handshake) = error else {
            panic!("expected handshake failure");
        };
        assert!(handshake.error().to_string().contains(ERROR_MESSAGE));
    });
    let server = server.build();

    let mut client = server.client();
    client
        .ctx()
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    client.connect_err();
    drop(server);

    assert_eq!(*handler_count.lock().unwrap(), 1);
}

#[test]
fn ticket_key_handler_requires_x509() {
    // SAFETY: this test only uses the guarded handler setter, which
    // rejects buffer contexts before calling the native X.509 API.
    let method = unsafe { SslMethod::tls_with_buffer() };
    let mut context = SslContext::builder(method).unwrap();

    let result =
        context.set_ticket_key_handler(|_, _, _| Ok::<_, ErrorStack>(TicketKeyOutcome::Decline));

    assert!(result.is_err());
}

#[derive(Default)]
struct TicketKeyHandlerState {
    encryption_count: u8,
    decryption_count: u8,
}

fn test_ticket_key_handler<'a>(
    state: &Mutex<TicketKeyHandlerState>,
    hmac_ctx: TicketHmacCtx<'a>,
    operation: TicketKeyOperation<'a>,
) -> Result<TicketKeyOutcome<'a>, ErrorStack> {
    const TEST_KEY_NAME: TicketKeyName = [5; 16];
    const TEST_AES_128_CBC_KEY: [u8; 16] = [2; 16];
    const TEST_HMAC_KEY: [u8; 32] = [3; 32];

    match operation {
        TicketKeyOperation::Encrypt { cipher } => {
            state.lock().unwrap().encryption_count += 1;

            let cipher = cipher.init(
                TEST_KEY_NAME,
                TicketCipher::Aes128Cbc,
                &TEST_AES_128_CBC_KEY,
            )?;
            let hmac = hmac_ctx.init(&TEST_HMAC_KEY, &MessageDigest::sha256())?;
            Ok(TicketKeyOutcome::Issue { cipher, hmac })
        }
        TicketKeyOperation::Decrypt { key_name, cipher } => {
            let renew = {
                let mut state = state.lock().unwrap();
                state.decryption_count += 1;
                state.decryption_count == 2
            };
            if key_name != &TEST_KEY_NAME {
                return Ok(TicketKeyOutcome::Decline);
            }

            let cipher = cipher.init(TicketCipher::Aes128Cbc, &TEST_AES_128_CBC_KEY)?;
            let hmac = hmac_ctx.init(&TEST_HMAC_KEY, &MessageDigest::sha256())?;
            if renew {
                Ok(TicketKeyOutcome::Renew { cipher, hmac })
            } else {
                Ok(TicketKeyOutcome::Accept { cipher, hmac })
            }
        }
    }
}
