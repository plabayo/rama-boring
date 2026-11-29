use crate::hash::MessageDigest;
use crate::ssl::test::Server;
use crate::ssl::SslVerifyMode;

#[test]
fn error_when_trusted_but_callback_returns_false() {
    let mut server = Server::builder();
    server.should_error();
    let server = server.build();
    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is OK
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        // But we return false
        false
    });

    client.connect_err();
}

#[test]
fn no_error_when_untrusted_but_callback_returns_true() {
    let server = Server::builder().build();
    let mut client = server.client();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is not OK
        assert!(!x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_err());
        // But we return true
        true
    });

    client.connect();
}

#[test]
fn no_error_when_trusted_and_callback_returns_true() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(|x509| {
        // The cert is OK
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        // And we return true
        true
    });
    client.connect();
}

#[test]
fn callback_receives_correct_certificate() {
    // Server sends the full chain (leaf + root)...
    let server = Server::builder_full_chain().build();
    // but client doesn't load the root as trusted.
    // So we expect an error.
    let mut client = server.client();
    let leaf_sha1 = super::test_certificate_sha1(super::CERT);
    let root_sha1 = super::test_certificate_sha1(super::ROOT_CERT);
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(move |x509| {
        assert!(!x509.verify_cert().unwrap());
        // This is set to the root, since that's the problematic cert.
        assert!(x509.current_cert().is_some());
        // This is set to the leaf, since that's the cert we're verifying.
        assert!(x509.cert().is_some());
        assert!(x509.verify_result().is_err());

        let root = x509
            .current_cert()
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(&*root, root_sha1);

        let leaf = x509.cert().unwrap().digest(MessageDigest::sha1()).unwrap();
        assert_eq!(&*leaf, leaf_sha1);

        // Test that `untrusted` is set to the original chain.
        assert_eq!(x509.untrusted().unwrap().len(), 2);
        let leaf = x509
            .untrusted()
            .unwrap()
            .get(0)
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(&*leaf, leaf_sha1);
        let root = x509
            .untrusted()
            .unwrap()
            .get(1)
            .unwrap()
            .digest(MessageDigest::sha1())
            .unwrap();
        assert_eq!(&*root, root_sha1);
        true
    });

    client.connect();
}

#[test]
fn callback_receives_correct_chain() {
    let server = Server::builder().build();
    let mut client = server.client_with_root_ca();
    let leaf_sha1 = super::test_certificate_sha1(super::CERT);
    let root_sha1 = super::test_certificate_sha1(super::ROOT_CERT);
    client.ctx().set_verify(SslVerifyMode::PEER);
    client.ctx().set_cert_verify_callback(move |x509| {
        assert!(x509.verify_cert().unwrap());
        assert!(x509.current_cert().is_some());
        assert!(x509.verify_result().is_ok());
        let chain = x509.chain().unwrap();
        assert!(chain.len() == 2);
        let leaf_cert = chain.get(0).unwrap();
        let leaf_digest = leaf_cert.digest(MessageDigest::sha1()).unwrap();
        assert_eq!(&*leaf_digest, leaf_sha1);
        let root_cert = chain.get(1).unwrap();
        let root_digest = root_cert.digest(MessageDigest::sha1()).unwrap();
        assert_eq!(&*root_digest, root_sha1);
        true
    });

    client.connect();
}

#[test]
fn tls_peer_sha1_certificate_policy_uses_the_initialized_store_context() {
    use crate::pkey::PKey;
    use crate::x509::{verify::X509VerifyFlags, X509VerifyError, X509};
    use std::sync::{Arc, Mutex};

    let ca = X509::from_pem(include_bytes!("../../../test/root-ca.pem")).unwrap();
    let ca_key = PKey::private_key_from_pem(include_bytes!("../../../test/root-ca.key")).unwrap();
    let template = X509::from_pem(include_bytes!("../../../test/cert.pem")).unwrap();
    let mut leaf = X509::builder().unwrap();
    leaf.set_version(2).unwrap();
    leaf.set_serial_number(template.serial_number()).unwrap();
    leaf.set_subject_name(template.subject_name()).unwrap();
    leaf.set_issuer_name(ca.subject_name()).unwrap();
    leaf.set_not_before(template.not_before()).unwrap();
    leaf.set_not_after(template.not_after()).unwrap();
    leaf.set_pubkey(&template.public_key().unwrap()).unwrap();
    leaf.sign(&ca_key, MessageDigest::sha1()).unwrap();
    let leaf = leaf.build();

    for reject_sha1 in [false, true] {
        let mut server = Server::builder();
        server.ctx().set_certificate(&leaf).unwrap();
        if reject_sha1 {
            server.should_error();
        }
        let server = server.build();
        let mut client = server.client_with_root_ca();
        client.ctx().set_verify(SslVerifyMode::PEER);
        if reject_sha1 {
            let observed = Arc::new(Mutex::new(None));
            let result = observed.clone();
            client.ctx().set_cert_verify_callback(move |ctx| {
                ctx.verify_param_mut()
                    .clear_flags(X509VerifyFlags::ALLOW_SHA1);
                let verified = ctx.verify_cert().unwrap_or(false);
                *result.lock().unwrap() = ctx.verify_result().err();
                verified
            });
            client.connect_err();
            assert_eq!(
                *observed.lock().unwrap(),
                Some(X509VerifyError::CERT_SIGNATURE_FAILURE)
            );
        } else {
            client.connect();
        }
    }
}
