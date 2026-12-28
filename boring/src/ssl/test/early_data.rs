use super::server::Server;
use crate::ssl::{
    ErrorCode, Ssl, SslContext, SslEarlyDataReason, SslFiletype, SslMethod, SslSession,
    SslSessionCacheMode, SslStream, SslVersion,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

#[test]
fn early_data_state() {
    let mut server = Server::builder();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server.ssl_cb(|ssl| {
        assert_eq!(ssl.early_data_reason(), SslEarlyDataReason::UNKNOWN);
        assert!(!ssl.in_early_data());
        ssl.set_early_data_enabled(true);
    });
    server.io_cb(|stream| {
        assert_eq!(
            stream.ssl().early_data_reason(),
            SslEarlyDataReason::NO_SESSION_OFFERED
        );
        assert!(!stream.ssl().in_early_data());
    });

    server.build().client().connect();
}

#[test]
fn early_data_capable_session() {
    assert_session_early_data_capability(false);
    assert_session_early_data_capability(true);
}

fn assert_session_early_data_capability(enabled: bool) {
    let mut server = Server::builder();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server.ctx().set_early_data_enabled(enabled);
    let server = server.build();

    let found_session = Arc::new(AtomicBool::new(false));
    let mut client = server.client();
    client
        .ctx()
        .set_session_cache_mode(SslSessionCacheMode::CLIENT);
    client.ctx().set_early_data_enabled(enabled);
    let callback_found_session = found_session.clone();
    client.ctx().set_new_session_callback(move |_, session| {
        assert_eq!(session.is_early_data_capable(), enabled);
        callback_found_session.store(true, Ordering::SeqCst);
    });

    client.connect();

    assert!(found_session.load(Ordering::SeqCst));
}

#[test]
fn accepted_early_data() {
    const EARLY_DATA: &[u8] = b"early data";

    let server_context = early_data_server_context();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        accept_initial_session(&listener, &server_context);

        let socket = listener.accept().unwrap().0;
        let ssl = Ssl::new(&server_context).unwrap();
        let mut stream = ssl.accept(socket).unwrap();
        assert!(stream.ssl().in_early_data());
        assert!(stream.ssl().early_data_reason().is_accepted());
        assert!(stream.ssl().session_reused());

        let mut buf = [0; EARLY_DATA.len()];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, EARLY_DATA);

        let mut one_rtt_data = [0];
        stream.read_exact(&mut one_rtt_data).unwrap();
        assert_eq!(one_rtt_data, [1]);
        assert!(!stream.ssl().in_early_data());
        assert!(stream.ssl().early_data_reason().is_accepted());
        stream.write_all(&[0]).unwrap();
    });

    let mut stream = resume_with_early_data(addr);
    assert!(stream.ssl().in_early_data());
    assert_eq!(stream.ssl_write(EARLY_DATA).unwrap(), EARLY_DATA.len());

    stream.do_handshake().unwrap();
    assert!(!stream.ssl().in_early_data());
    assert!(stream.ssl().early_data_reason().is_accepted());
    assert!(stream.ssl().session_reused());
    stream.write_all(&[1]).unwrap();
    stream.read_exact(&mut [0]).unwrap();

    server.join().unwrap();
}

#[test]
fn rejected_early_data() {
    const EARLY_DATA: &[u8] = b"early data";

    let server_context = early_data_server_context();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        accept_initial_session(&listener, &server_context);

        let socket = listener.accept().unwrap().0;
        let mut ssl = Ssl::new(&server_context).unwrap();
        ssl.set_early_data_enabled(false);
        assert!(ssl.accept(socket).is_err());
    });

    let mut stream = resume_with_early_data(addr);
    assert!(stream.ssl().in_early_data());
    assert_eq!(stream.ssl_write(EARLY_DATA).unwrap(), EARLY_DATA.len());

    let error = stream.do_handshake().unwrap_err();
    assert_eq!(error.code(), ErrorCode::EARLY_DATA_REJECTED);
    assert_eq!(
        stream.ssl().early_data_reason(),
        SslEarlyDataReason::PEER_DECLINED
    );
    let error = stream.do_handshake().unwrap_err();
    assert_eq!(error.code(), ErrorCode::EARLY_DATA_REJECTED);

    drop(stream);
    server.join().unwrap();
}

fn early_data_server_context() -> SslContext {
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context.set_certificate_chain_file("test/cert.pem").unwrap();
    context
        .set_private_key_file("test/key.pem", SslFiletype::PEM)
        .unwrap();
    context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    context.set_early_data_enabled(true);
    context.build()
}

fn early_data_client_context() -> (SslContext, Arc<Mutex<Vec<SslSession>>>) {
    let sessions = Arc::new(Mutex::new(Vec::new()));
    let callback_sessions = sessions.clone();
    let mut context = SslContext::builder(SslMethod::tls()).unwrap();
    context
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    context.set_early_data_enabled(true);
    context.set_session_cache_mode(SslSessionCacheMode::CLIENT);
    context.set_new_session_callback(move |_, session| {
        callback_sessions.lock().unwrap().push(session);
    });
    (context.build(), sessions)
}

fn accept_initial_session(listener: &TcpListener, context: &SslContext) {
    let socket = listener.accept().unwrap().0;
    let ssl = Ssl::new(context).unwrap();
    let mut stream = ssl.accept(socket).unwrap();
    stream.write_all(&[0]).unwrap();
}

fn resume_with_early_data(addr: SocketAddr) -> SslStream<TcpStream> {
    let (context, sessions) = early_data_client_context();
    let ssl = Ssl::new(&context).unwrap();
    let mut stream = ssl.connect(TcpStream::connect(addr).unwrap()).unwrap();
    stream.read_exact(&mut [0]).unwrap();
    drop(stream);

    let session = sessions.lock().unwrap().pop().unwrap();
    assert!(session.is_early_data_capable());
    let mut ssl = Ssl::new(&context).unwrap();
    // SAFETY: This callback queue is private to the client context that
    // created both connections. Only the initial connection has run.
    unsafe { ssl.set_session(&session).unwrap() };
    ssl.connect(TcpStream::connect(addr).unwrap()).unwrap()
}
