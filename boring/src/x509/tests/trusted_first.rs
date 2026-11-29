//! See
//! <https://github.com/google/boringssl/blob/cc696073cffe7978d489297fbdeac4c0030384aa/crypto/x509/x509_test.cc#L3977-L3980>

use crate::stack::Stack;
use crate::x509::store::X509StoreBuilder;
use crate::x509::verify::{X509VerifyFlags, X509VerifyParamRef};
use crate::x509::{X509Ref, X509StoreContext, X509VerifyError, X509VerifyResult, X509};

#[test]
fn test_verify_cert() {
    let root2 = X509::from_pem(include_bytes!("../../../test/root-ca-2.pem")).unwrap();
    let root1 = X509::from_pem(include_bytes!("../../../test/root-ca.pem")).unwrap();
    let root1_cross = X509::from_pem(include_bytes!("../../../test/root-ca-cross.pem")).unwrap();
    let intermediate = X509::from_pem(include_bytes!("../../../test/intermediate-ca.pem")).unwrap();
    let leaf = X509::from_pem(include_bytes!("../../../test/cert-with-intermediate.pem")).unwrap();

    assert_eq!(Ok(()), verify(&leaf, &[&root1], &[&intermediate], |_| {}));

    assert_eq!(
        Ok(()),
        verify(
            &leaf,
            &[&root1, &root2],
            &[&intermediate, &root1_cross],
            |_| {}
        )
    );

    assert_eq!(
        Ok(()),
        verify(
            &leaf,
            &[&root1, &root2],
            &[&intermediate, &root1_cross],
            |param| param.set_flags(X509VerifyFlags::TRUSTED_FIRST),
        )
    );

    // The current verifier always prefers the valid path to root1.
    assert_eq!(
        Ok(()),
        verify(
            &leaf,
            &[&root1, &root2],
            &[&intermediate, &root1_cross],
            |param| param.clear_flags(X509VerifyFlags::TRUSTED_FIRST),
        )
    );

    assert_eq!(
        Ok(()),
        verify(&leaf, &[&root1], &[&intermediate, &root1_cross], |param| {
            param.clear_flags(X509VerifyFlags::TRUSTED_FIRST)
        })
    );
    assert_eq!(
        Err(X509VerifyError::CERT_HAS_EXPIRED),
        verify(&leaf, &[&root2], &[&intermediate, &root1_cross], |_| {})
    );
}

#[test]
fn sha1_certificate_signature_policy_can_be_disabled_and_enabled() {
    use crate::hash::MessageDigest;
    use crate::pkey::PKey;

    let ca = X509::from_pem(include_bytes!("../../../test/root-ca.pem")).unwrap();
    let ca_key = PKey::private_key_from_pem(include_bytes!("../../../test/root-ca.key")).unwrap();
    let template =
        X509::from_pem(include_bytes!("../../../test/cert-with-intermediate.pem")).unwrap();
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
    // API 45 retains SHA-1 in its default verification parameters.
    let mut store = X509StoreBuilder::new().unwrap();
    store.add_cert(ca.clone()).unwrap();
    store
        .verify_param_mut()
        .clear_flags(X509VerifyFlags::ALLOW_SHA1);
    let store = store.build();
    let mut store_ctx = X509StoreContext::new().unwrap();
    let chain = Stack::new().unwrap();
    store_ctx
        .init(&store, &leaf, &chain, |ctx| {
            assert!(ctx
                .verify_param_mut()
                .flags()
                .contains(X509VerifyFlags::ALLOW_SHA1));
            Ok(())
        })
        .unwrap();
    assert_eq!(Ok(()), verify(&leaf, &[&ca], &[], |_| {}));
    assert!(verify(&leaf, &[&ca], &[], |param| {
        param.clear_flags(X509VerifyFlags::ALLOW_SHA1)
    })
    .is_err());
    assert_eq!(
        Ok(()),
        verify(&leaf, &[&ca], &[], |param| {
            param.set_flags(X509VerifyFlags::ALLOW_SHA1)
        })
    );
}

fn verify(
    cert: &X509Ref,
    trusted: &[&X509Ref],
    untrusted: &[&X509Ref],
    configure: impl FnOnce(&mut X509VerifyParamRef),
) -> X509VerifyResult {
    let trusted = {
        let mut builder = X509StoreBuilder::new().unwrap();

        for cert in trusted {
            builder.add_cert(cert).unwrap();
        }

        builder.build()
    };

    let untrusted = {
        let mut stack = Stack::new().unwrap();

        for cert in untrusted {
            stack.push((**cert).to_owned()).unwrap();
        }

        stack
    };

    let mut store_ctx = X509StoreContext::new().unwrap();

    store_ctx
        .init(&trusted, cert, &untrusted, |ctx| {
            // Evaluate the fixture chain within the valid root1 lifetime.
            ctx.verify_param_mut().set_time(1_893_456_000); // 2030-01-01
            configure(ctx.verify_param_mut());
            ctx.verify_cert().unwrap();

            Ok(ctx.verify_result())
        })
        .expect("failed to obtain X509VerifyResult")
}
