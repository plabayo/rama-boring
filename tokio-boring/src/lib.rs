//! Async TLS streams backed by BoringSSL
//!
//! This library is an implementation of TLS streams using BoringSSL for
//! negotiating the connection. Each TLS stream implements the `Read` and
//! `Write` traits to interact and interoperate with the rest of the futures I/O
//! ecosystem. Client connections initiated from this crate verify hostnames
//! automatically and by default.
//!
//! `tokio-boring` exports this ability through [`accept`] and [`connect`]. `accept` should
//! be used by servers, and `connect` by clients. These augment the functionality provided by the
//! `rama-boring` crate, on which this crate is built. Configuration of TLS parameters is still
//! primarily done through the `rama-boring` crate. DNS names and IP addresses
//! are both verified as peer identities; IP addresses are not sent as SNI.
#![warn(missing_docs)]

use rama_boring::ssl::{
    self, ConnectConfiguration, ErrorCode, MidHandshakeSslStream, ShutdownResult, SslAcceptor,
    SslRef,
};
use rama_boring_sys as ffi;
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::io::{self, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

mod async_callbacks;
mod bridge;

use self::bridge::AsyncStreamBridge;

pub use crate::async_callbacks::SslContextBuilderExt;
pub use rama_boring::ssl::{
    AsyncPrivateKeyMethod, AsyncPrivateKeyMethodError, AsyncSelectCertError, BoxCertificateFinish,
    BoxCertificateFuture, BoxGetSessionFinish, BoxGetSessionFuture, BoxPrivateKeyMethodFinish,
    BoxPrivateKeyMethodFuture, BoxSelectCertFinish, BoxSelectCertFuture, ExDataFuture,
};

/// Asynchronously performs a client-side TLS handshake over the provided stream.
///
/// This function automatically sets the task waker on the `Ssl` from `config` to
/// allow to make use of async callbacks provided by the boring crate.
/// The peer identity follows [`ConnectConfiguration::into_ssl`] semantics.
pub async fn connect<S>(
    config: ConnectConfiguration,
    peer_identity: Option<&str>,
    stream: S,
) -> Result<SslStream<S>, HandshakeError<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mid_handshake = config
        .setup_connect(peer_identity, AsyncStreamBridge::new(stream))
        .map_err(|err| HandshakeError(ssl::HandshakeError::SetupFailure(err)))?;

    HandshakeFuture(Some(mid_handshake)).await
}

/// Asynchronously performs a server-side TLS handshake over the provided stream.
///
/// This function automatically sets the task waker on the `Ssl` from `config` to
/// allow to make use of async callbacks provided by the boring crate.
pub async fn accept<S>(acceptor: &SslAcceptor, stream: S) -> Result<SslStream<S>, HandshakeError<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mid_handshake = acceptor
        .setup_accept(AsyncStreamBridge::new(stream))
        .map_err(|err| HandshakeError(ssl::HandshakeError::SetupFailure(err)))?;

    HandshakeFuture(Some(mid_handshake)).await
}

fn cvt<T>(r: io::Result<T>) -> Poll<io::Result<T>> {
    match r {
        Ok(v) => Poll::Ready(Ok(v)),
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
        Err(e) => Poll::Ready(Err(e)),
    }
}

/// A partially constructed `SslStream`, useful for unusual handshakes.
pub struct SslStreamBuilder<S> {
    inner: ssl::SslStreamBuilder<AsyncStreamBridge<S>>,
}

impl<S> SslStreamBuilder<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Begins creating an `SslStream` atop `stream`.
    pub fn new(ssl: ssl::Ssl, stream: S) -> Self {
        Self {
            inner: ssl::SslStreamBuilder::new(ssl, AsyncStreamBridge::new(stream)),
        }
    }

    /// Initiates a server-side TLS handshake. See [`HandshakeFuture`] for cancellation.
    pub async fn accept(self) -> Result<SslStream<S>, HandshakeError<S>> {
        let mid_handshake = self.inner.setup_accept();

        HandshakeFuture(Some(mid_handshake)).await
    }

    /// Initiates a client-side TLS handshake. See [`HandshakeFuture`] for cancellation.
    pub async fn connect(self) -> Result<SslStream<S>, HandshakeError<S>> {
        let mid_handshake = self.inner.setup_connect();

        HandshakeFuture(Some(mid_handshake)).await
    }
}

impl<S> SslStreamBuilder<S> {
    /// Returns a shared reference to the `Ssl` object associated with this builder.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        self.inner.ssl()
    }

    /// Returns a mutable reference to the `Ssl` object associated with this builder.
    pub fn ssl_mut(&mut self) -> &mut SslRef {
        self.inner.ssl_mut()
    }
}

/// A wrapper around an underlying raw stream which implements the SSL
/// protocol.
///
/// A `SslStream<S>` represents a handshake that has been completed successfully
/// and both the server and the client are ready for receiving and sending
/// data. Bytes read from a `SslStream` are decrypted from `S` and bytes written
/// to a `SslStream` are encrypted when passing through to `S`.
///
/// Shutting down the writer sends the local TLS close notification and shuts
/// down the underlying writer. Continue reading to receive any remaining
/// application data and the peer's close notification.
#[derive(Debug)]
pub struct SslStream<S>(ssl::SslStream<AsyncStreamBridge<S>>);

impl<S> SslStream<S> {
    /// Returns a shared reference to the `Ssl` object associated with this stream.
    #[must_use]
    pub fn ssl(&self) -> &SslRef {
        self.0.ssl()
    }

    /// Returns a mutable reference to the `Ssl` object associated with this stream.
    pub fn ssl_mut(&mut self) -> &mut SslRef {
        self.0.ssl_mut()
    }

    /// Returns a shared reference to the underlying stream.
    #[must_use]
    pub fn get_ref(&self) -> &S {
        &self.0.get_ref().stream
    }

    /// Returns a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.0.get_mut().stream
    }

    /// Consumes this `SslStream`, returning the underlying stream.
    ///
    /// This does not perform a TLS shutdown, so no close notification is sent
    /// to the peer. Any data that BoringSSL has already read from the
    /// underlying stream but that has not yet been returned by a read on this
    /// `SslStream` is discarded.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.0.into_inner().stream
    }

    fn run_in_context<F, R>(&mut self, ctx: &mut Context<'_>, f: F) -> R
    where
        F: FnOnce(&mut ssl::SslStream<AsyncStreamBridge<S>>) -> R,
    {
        self.0.get_mut().set_waker(Some(ctx));

        let result = f(&mut self.0);

        // Callback and transport panics inside `f` become errors, so this runs
        // after every call; the context is also set before any use of the
        // inner async stream.
        self.0.get_mut().set_waker(None);

        result
    }
}

impl<S> SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Constructs an `SslStream` from a pointer to the underlying OpenSSL `SSL` struct.
    ///
    /// This is useful if the handshake has already been completed elsewhere.
    ///
    /// # Safety
    ///
    /// The caller must ensure the pointer is valid.
    pub unsafe fn from_raw_parts(ssl: *mut ffi::SSL, stream: S) -> Self {
        Self(ssl::SslStream::from_raw_parts(
            ssl,
            AsyncStreamBridge::new(stream),
        ))
    }
}

impl<S> AsyncRead for SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        ctx: &mut Context<'_>,
        buf: &mut ReadBuf,
    ) -> Poll<io::Result<()>> {
        self.run_in_context(ctx, |s| {
            // SAFETY: read_uninit does not de-initialize the buffer.
            match cvt(s.read_uninit(unsafe { buf.unfilled_mut() }))? {
                Poll::Ready(nread) => {
                    unsafe {
                        buf.assume_init(nread);
                    }
                    buf.advance(nread);
                    Poll::Ready(Ok(()))
                }
                Poll::Pending => Poll::Pending,
            }
        })
    }
}

impl<S> AsyncWrite for SslStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        ctx: &mut Context,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.run_in_context(ctx, |s| cvt(s.write(buf)))
    }

    fn poll_flush(mut self: Pin<&mut Self>, ctx: &mut Context) -> Poll<io::Result<()>> {
        self.run_in_context(ctx, |s| cvt(s.flush()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, ctx: &mut Context) -> Poll<io::Result<()>> {
        if !self.0.get_ref().tls_shutdown_complete {
            match self.run_in_context(ctx, |s| s.shutdown()) {
                Ok(ShutdownResult::Sent | ShutdownResult::Received) => {}
                Err(ref e) if e.code() == ErrorCode::ZERO_RETURN => {}
                Err(ref e)
                    if e.code() == ErrorCode::WANT_READ || e.code() == ErrorCode::WANT_WRITE =>
                {
                    return Poll::Pending;
                }
                Err(e) => {
                    return Poll::Ready(Err(e.into_io_error().unwrap_or_else(io::Error::other)));
                }
            }
            self.0.get_mut().tls_shutdown_complete = true;
        }

        Pin::new(&mut self.0.get_mut().stream).poll_shutdown(ctx)
    }
}

/// The error type returned after a failed handshake.
pub struct HandshakeError<S>(ssl::HandshakeError<AsyncStreamBridge<S>>);

#[derive(Debug)]
/// Exposed SslError
pub struct SslError {
    library: Option<&'static str>,
    file: &'static str,
    line: u32,
    reason: Option<String>,
    reason_code: rama_boring::libc_types::c_int,
    library_code: rama_boring::libc_types::c_int,
}

impl SslError {
    /// Returns the name of the library reporting the error, if available.
    pub fn library(&self) -> Option<&'static str> {
        self.library
    }

    /// Returns the name of the source file which encountered the error.
    pub fn file(&self) -> &'static str {
        self.file
    }

    /// Returns the line in the source file which encountered the error.
    ///
    /// 0 if unknown
    pub fn line(&self) -> u32 {
        self.line
    }

    /// Returns the reason for the error.
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Returns reason code corresponding to some of the `{lib}_R_{reason}` constants.
    ///
    /// Reason codes are ambiguous, and different libraries reuse the same numeric values for different errors.
    /// Use [`SslError::library_code`] to compare error codes.
    pub fn reason_code(&self) -> rama_boring::libc_types::c_int {
        self.reason_code
    }

    /// Returns the raw OpenSSL error constant for the library reporting the error (`ERR_LIB_{name}`).
    pub fn library_code(&self) -> rama_boring::libc_types::c_int {
        self.library_code
    }
}

impl fmt::Display for SslError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "lib={:?} rfile={} line={} lib_code={} reason={:?} reason_code={}",
            self.library, self.file, self.line, self.library_code, self.reason, self.reason_code,
        )
    }
}

impl std::error::Error for SslError {}

#[derive(Debug)]
/// Exposed SslError stack
pub struct SslErrorStack {
    // there will always be at least 1 error
    errors: Vec<SslError>,
}

impl SslErrorStack {
    /// Return the first error from the error stack
    pub fn first(&self) -> &SslError {
        // assumed to always have at least 1 error
        &self.errors[0]
    }

    /// Return the first error from the error stack
    pub fn into_first(self) -> SslError {
        // assumed to always have at least 1 error
        self.errors.into_iter().next().unwrap()
    }

    /// Return an iterator over all errors in this error stack
    pub fn iter(&self) -> impl Iterator<Item = &SslError> {
        self.errors.iter()
    }
}

impl fmt::Display for SslErrorStack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, e) in self.errors.iter().enumerate() {
            writeln!(f, "#{i} {e}")?;
        }
        Ok(())
    }
}

impl std::error::Error for SslErrorStack {}

impl<S> HandshakeError<S> {
    /// Returns a shared reference to the `Ssl` object associated with this error.
    #[must_use]
    pub fn ssl(&self) -> Option<&SslRef> {
        match &self.0 {
            ssl::HandshakeError::Failure(s) => Some(s.ssl()),
            _ => None,
        }
    }

    /// Converts error to the source data stream that was used for the handshake.
    #[must_use]
    pub fn into_source_stream(self) -> Option<S> {
        match self.0 {
            ssl::HandshakeError::Failure(s) => Some(s.into_source_stream().stream),
            _ => None,
        }
    }

    /// Returns a reference to the source data stream.
    #[must_use]
    pub fn as_source_stream(&self) -> Option<&S> {
        match &self.0 {
            ssl::HandshakeError::Failure(s) => Some(&s.get_ref().stream),
            _ => None,
        }
    }

    /// Returns the error code, if any.
    #[must_use]
    pub fn code(&self) -> Option<ErrorCode> {
        match &self.0 {
            ssl::HandshakeError::Failure(s) => Some(s.error().code()),
            _ => None,
        }
    }

    /// Returns a reference to the inner I/O error, if any.
    #[must_use]
    pub fn as_io_error(&self) -> Option<&io::Error> {
        match &self.0 {
            ssl::HandshakeError::Failure(s) => s.error().io_error(),
            _ => None,
        }
    }

    /// Returns a reference to the inner I/O error, if any.
    #[must_use]
    pub fn as_ssl_error_stack(&self) -> Option<SslErrorStack> {
        if let ssl::HandshakeError::Failure(s) = &self.0 {
            if let Some(error_stack) = s.error().ssl_error() {
                if error_stack.errors().is_empty() {
                    return None;
                }
                let n = error_stack.errors().len().min(8);
                let mut errors = Vec::with_capacity(n);
                for e in error_stack.errors().iter().take(n) {
                    errors.push(SslError {
                        library: e.library(),
                        file: e.file(),
                        line: e.line(),
                        reason: e.reason().map(ToString::to_string),
                        reason_code: e.reason_code(),
                        library_code: e.library_code(),
                    });
                }
                return Some(SslErrorStack { errors });
            }
        }
        None
    }
}

impl<S> fmt::Debug for HandshakeError<S>
where
    S: fmt::Debug,
{
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, fmt)
    }
}

impl<S> fmt::Display for HandshakeError<S> {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, fmt)
    }
}

impl<S> Error for HandshakeError<S>
where
    S: fmt::Debug,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.0.source()
    }
}

/// Future for an ongoing TLS handshake.
///
/// Dropping this future drops the SSL and pending callback futures. An owned
/// transport is dropped; a borrowed transport remains with its caller, but TLS
/// bytes already exchanged are not rolled back.
/// Retaining this same future after a cancelled wait (for example, a timeout on
/// `&mut future`) permits resuming the handshake. Cancellation does not undo
/// external effects or abort tasks spawned independently by callbacks.
///
/// See [`connect`] and [`accept`].
pub struct HandshakeFuture<S>(Option<MidHandshakeSslStream<AsyncStreamBridge<S>>>);

impl<S> Future for HandshakeFuture<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<SslStream<S>, HandshakeError<S>>;

    fn poll(mut self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut mid_handshake = self.0.take().expect("future polled after completion");

        mid_handshake.get_mut().set_waker(Some(ctx));
        mid_handshake
            .ssl_mut()
            .set_task_waker(Some(ctx.waker().clone()));

        match mid_handshake.handshake() {
            Ok(mut stream) => {
                stream.get_mut().set_waker(None);
                stream.ssl_mut().set_task_waker(None);

                Poll::Ready(Ok(SslStream(stream)))
            }
            Err(ssl::HandshakeError::WouldBlock(mut mid_handshake)) => {
                mid_handshake.get_mut().set_waker(None);
                mid_handshake.ssl_mut().set_task_waker(None);

                self.0 = Some(mid_handshake);

                Poll::Pending
            }
            Err(ssl::HandshakeError::Failure(mut mid_handshake)) => {
                mid_handshake.get_mut().set_waker(None);
                mid_handshake.ssl_mut().set_task_waker(None);

                Poll::Ready(Err(HandshakeError(ssl::HandshakeError::Failure(
                    mid_handshake,
                ))))
            }
            Err(err @ ssl::HandshakeError::SetupFailure(_)) => {
                Poll::Ready(Err(HandshakeError(err)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_boring::ssl::{SslConnector, SslMethod};
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use std::task::{Wake, Waker};
    use tokio::io::AsyncReadExt;

    struct CountingWake(AtomicUsize);

    impl Wake for CountingWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn failed_handshake_releases_task_waker() {
        let config = SslConnector::no_default_verify_builder(SslMethod::tls())
            .unwrap()
            .build()
            .configure()
            .unwrap();
        let (stream, peer) = tokio::io::duplex(4096);
        drop(peer);

        let wake = Arc::new(CountingWake(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wake));
        let mut context = Context::from_waker(&waker);
        let expected_count = Arc::strong_count(&wake);
        let mut future = std::pin::pin!(connect(config, None, stream));

        let Poll::Ready(Err(error)) = future.as_mut().poll(&mut context) else {
            panic!("closed peer must fail the handshake immediately");
        };

        assert_eq!(Arc::strong_count(&wake), expected_count);
        drop(error);
    }

    #[tokio::test]
    async fn pending_handshake_then_closed_peer_is_safe() {
        for iteration in 0..256 {
            for alps in [false, true] {
                let mut connector =
                    SslConnector::no_default_verify_builder(SslMethod::tls()).unwrap();
                connector.set_extension_order(&[16, 17_613]).unwrap();
                let mut config = connector.build().configure().unwrap();
                config.set_alps_use_new_codepoint(true);
                if alps {
                    config.set_alpn_protos(b"\x02h2").unwrap();
                    config.add_application_settings(b"h2").unwrap();
                } else {
                    config.set_alpn_protos(b"\x08http/1.1").unwrap();
                }

                let (stream, mut peer) = tokio::io::duplex(64 * 1024);
                let connect = tokio::spawn(connect(config, None, stream));

                let mut first_byte = [0];
                peer.read_exact(&mut first_byte).await.unwrap();
                drop(peer);

                let error = connect
                    .await
                    .unwrap_or_else(|error| {
                        panic!(
                            "iteration {iteration}, alps {alps}: handshake task panicked: {error}"
                        )
                    })
                    .unwrap_err();
                drop(error);
            }
        }
    }
}
