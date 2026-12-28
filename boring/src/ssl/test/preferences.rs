use super::server::Server;
use crate::ssl::{
    CompliancePolicy, Ssl, SslCipher, SslCipherId, SslContext, SslMethod, SslOptions,
    SslSignatureAlgorithm, SslVersion, Tls13CipherList,
};
use foreign_types::ForeignType;

#[test]
fn cipher_id() {
    let id = SslCipherId::ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    assert_eq!(id.as_raw(), 0xc02f);
    assert_eq!(SslCipherId::from(0xc02f), id);
    assert_eq!(u16::from(id), 0xc02f);
    assert_eq!(id.name(), Some("ECDHE-RSA-AES128-GCM-SHA256"));

    let cipher = SslCipher::from_id(id).unwrap();
    assert_eq!(cipher.id(), id);
    assert_eq!(cipher.protocol_id(), id.as_raw());
    assert_eq!(
        cipher.key_exchange_nid().unwrap().as_raw(),
        crate::ffi::NID_kx_ecdhe
    );
    assert_eq!(SslCipher::from_value(id.as_raw()).unwrap().id(), id);
}

#[test]
fn legacy_cipher_ids() {
    assert_eq!(SslCipherId::RSA_WITH_RC4_128_SHA.as_raw(), 0x0005);
    assert_eq!(SslCipherId::ECDHE_RSA_WITH_RC4_128_SHA.as_raw(), 0xc011);
    assert_eq!(
        SslCipherId::ECDHE_RSA_WITH_AES_256_CBC_SHA384.as_raw(),
        0xc028
    );
    assert_eq!(
        SslCipherId::ECDHE_RSA_WITH_3DES_EDE_CBC_SHA.as_raw(),
        0xc012
    );
    assert_eq!(SslCipherId::ECDHE_ECDSA_WITH_RC4_128_SHA.as_raw(), 0xc007);
    assert_eq!(
        SslCipherId::ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA.as_raw(),
        0xc008
    );
}

#[test]
fn psk_cipher_ids() {
    assert_eq!(SslCipherId::PSK_WITH_AES_128_CBC_SHA.as_raw(), 0x008c);
    assert_eq!(SslCipherId::PSK_WITH_AES_256_CBC_SHA.as_raw(), 0x008d);
    assert_eq!(SslCipherId::ECDHE_PSK_WITH_AES_128_CBC_SHA.as_raw(), 0xc035);
    assert_eq!(SslCipherId::ECDHE_PSK_WITH_AES_256_CBC_SHA.as_raw(), 0xc036);
    assert_eq!(
        SslCipherId::ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256.as_raw(),
        0xccac
    );
    assert_eq!(
        SslCipherId::ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256.name(),
        Some("ECDHE-PSK-CHACHA20-POLY1305")
    );
}

#[test]
fn unknown_cipher_id() {
    assert_eq!(SslCipherId::from_raw(u16::MAX).name(), None);
}

#[test]
fn cipher_id_debug() {
    assert_eq!(
        format!("{:?}", SslCipherId::AES_128_GCM_SHA256),
        "TLS_AES_128_GCM_SHA256"
    );

    for (id, name) in [
        (SslCipherId::RSA_WITH_RC4_128_SHA, "RC4-SHA"),
        (SslCipherId::ECDHE_RSA_WITH_RC4_128_SHA, "ECDHE-RSA-RC4-SHA"),
        (
            SslCipherId::ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
            "ECDHE-RSA-DES-CBC3-SHA",
        ),
        (SslCipherId::RSA_WITH_AES_256_CBC_SHA256, "AES256-SHA256"),
        (
            SslCipherId::ECDHE_RSA_WITH_AES_256_CBC_SHA384,
            "ECDHE-RSA-AES256-SHA384",
        ),
        (SslCipherId::RSA_WITH_AES_128_CBC_SHA256, "AES128-SHA256"),
        (
            SslCipherId::ECDHE_ECDSA_WITH_RC4_128_SHA,
            "ECDHE-ECDSA-RC4-SHA",
        ),
        (
            SslCipherId::ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA,
            "ECDHE-ECDSA-DES-CBC3-SHA",
        ),
        (
            SslCipherId::ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,
            "ECDHE-ECDSA-AES256-SHA384",
        ),
    ] {
        // Rama retains native 3DES and AES-CBC suites. RC4 is wire-only.
        assert_eq!(id.name(), (!name.contains("RC4")).then_some(name));
        assert_eq!(format!("{id:?}"), name);
    }

    assert_eq!(
        format!("{:?}", SslCipherId::from_raw(u16::MAX)),
        "SslCipherId(0xffff)"
    );
}

#[test]
fn tls13_cipher_list_debug() {
    let list = Tls13CipherList::new(&[
        &[],
        &[SslCipherId::AES_256_GCM_SHA384],
        &[
            SslCipherId::AES_128_GCM_SHA256,
            SslCipherId::CHACHA20_POLY1305_SHA256,
        ],
    ]);

    assert_eq!(list.len(), 3);
    assert!(!list.is_empty());
    assert_eq!(
        format!("{list:?}"),
        "Tls13CipherList { groups: [[TLS_AES_256_GCM_SHA384], [TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256]] }"
    );

    let list = Tls13CipherList::default();
    assert!(list.is_empty());
    assert_eq!(format!("{list:?}"), "Tls13CipherList { groups: [] }");
}

#[test]
fn set_tls13_cipher_list() {
    let server_ciphers = Tls13CipherList::new(&[&[
        SslCipherId::AES_128_GCM_SHA256,
        SslCipherId::AES_256_GCM_SHA384,
    ]]);
    let mut server = Server::builder();
    server
        .ctx()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    server.ctx().set_tls13_cipher_list(&server_ciphers).unwrap();
    let server = server.build();

    let client_ciphers = Tls13CipherList::new(&[
        &[SslCipherId::CHACHA20_POLY1305_SHA256],
        &[SslCipherId::AES_256_GCM_SHA384],
        &[SslCipherId::AES_128_GCM_SHA256],
    ]);
    let mut client = server.client().build().builder();
    client
        .ssl()
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    client.ssl().set_tls13_cipher_list(&client_ciphers).unwrap();

    let stream = client.connect();
    assert_eq!(
        stream.ssl().current_cipher().unwrap().id(),
        SslCipherId::AES_256_GCM_SHA384
    );
}

#[test]
fn reject_invalid_tls13_cipher_list() {
    let mut ctx = SslContext::builder(SslMethod::tls()).unwrap();

    let duplicate = Tls13CipherList::new(&[&[
        SslCipherId::AES_128_GCM_SHA256,
        SslCipherId::AES_128_GCM_SHA256,
    ]]);
    assert!(ctx.set_tls13_cipher_list(&duplicate).is_err());

    let legacy = Tls13CipherList::new(&[&[SslCipherId::ECDHE_RSA_WITH_AES_128_GCM_SHA256]]);
    assert!(ctx.set_tls13_cipher_list(&legacy).is_err());

    assert!(ctx
        .set_tls13_cipher_list(&Tls13CipherList::default())
        .is_ok());
}

#[test]
fn test_all_compliance_policies() {
    const FIPS_CIPHERS: &[&str] = &[
        "ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ];
    const CNSA1_CIPHERS: &[&str] = &[
        "ECDHE-ECDSA-AES256-GCM-SHA384",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "AES256-GCM-SHA384",
    ];

    let policies = [
        (
            CompliancePolicy::FIPS_202609,
            Some(SslVersion::TLS1_2),
            Some(SslVersion::TLS1_3),
            Some(FIPS_CIPHERS),
            true,
        ),
        (
            CompliancePolicy::CNSA_202407,
            Some(SslVersion::TLS1_2),
            Some(SslVersion::TLS1_3),
            None,
            false,
        ),
        (
            CompliancePolicy::CNSA1_202603,
            Some(SslVersion::TLS1_2),
            Some(SslVersion::TLS1_3),
            Some(CNSA1_CIPHERS),
            true,
        ),
        (
            CompliancePolicy::CNSA2_202603,
            Some(SslVersion::TLS1_3),
            Some(SslVersion::TLS1_3),
            None,
            false,
        ),
    ];

    for (policy, min_version, max_version, expected_ciphers, server_preference) in policies {
        let mut ctx_builder = SslContext::builder(SslMethod::tls()).unwrap();
        ctx_builder.set_compliance_policy(policy).unwrap();
        assert_eq!(
            ctx_builder.min_proto_version(),
            min_version,
            "context minimum version for {policy:?}"
        );
        assert_eq!(
            ctx_builder.max_proto_version(),
            max_version,
            "context maximum version for {policy:?}"
        );
        assert_eq!(
            ctx_builder
                .options()
                .contains(SslOptions::CIPHER_SERVER_PREFERENCE),
            server_preference,
            "context server preference for {policy:?}"
        );
        if let Some(expected_ciphers) = expected_ciphers {
            let ciphers: Vec<_> = ctx_builder
                .ciphers()
                .unwrap()
                .into_iter()
                .map(|cipher| cipher.name())
                .collect();
            assert_eq!(ciphers, expected_ciphers, "context ciphers for {policy:?}");
        }

        let ctx = SslContext::builder(SslMethod::tls()).unwrap().build();
        let mut ssl = Ssl::new(&ctx).unwrap();
        ssl.set_compliance_policy(policy).unwrap();
        assert_eq!(
            ssl.min_proto_version(),
            min_version,
            "SSL minimum version for {policy:?}"
        );
        assert_eq!(
            ssl.max_proto_version(),
            max_version,
            "SSL maximum version for {policy:?}"
        );
        assert_eq!(
            // SAFETY: This reads options on a live, exclusively owned connection.
            SslOptions::from_bits_retain(unsafe { crate::ffi::SSL_get_options(ssl.as_ptr()) })
                .contains(SslOptions::CIPHER_SERVER_PREFERENCE),
            server_preference,
            "SSL server preference for {policy:?}"
        );
        if let Some(expected_ciphers) = expected_ciphers {
            let ciphers: Vec<_> = ssl
                .ciphers()
                .into_iter()
                .map(|cipher| cipher.name())
                .collect();
            assert_eq!(ciphers, expected_ciphers, "SSL ciphers for {policy:?}");
        }
    }

    let mut server = Server::builder();
    server
        .ctx()
        .set_compliance_policy(CompliancePolicy::CNSA_202407)
        .unwrap();
    let server = server.build();
    let client_ciphers = Tls13CipherList::new(&[
        &[SslCipherId::CHACHA20_POLY1305_SHA256],
        &[SslCipherId::AES_128_GCM_SHA256],
        &[SslCipherId::AES_256_GCM_SHA384],
    ]);
    let mut client = server.client().build().builder();
    client.ssl().set_tls13_cipher_list(&client_ciphers).unwrap();
    let stream = client.connect();
    assert_eq!(
        stream.ssl().current_cipher().unwrap().id(),
        SslCipherId::AES_256_GCM_SHA384
    );
}

#[test]
fn set_signing_algorithm_prefs_ctx_accepts_matching() {
    let mut server_builder = Server::builder();
    server_builder
        .ctx()
        .set_signing_algorithm_prefs(&[SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256])
        .expect("signing prefs should be accepted");
    let server = server_builder.build();

    let s = server.client().connect();
    let sa = s.ssl().peer_signature_algorithm().unwrap();
    assert_eq!(sa, SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256);
}

#[test]
fn set_signing_algorithm_prefs_ssl_accepts_matching() {
    let mut server_builder = Server::builder();
    server_builder.ssl_cb(|ssl| {
        ssl.set_signing_algorithm_prefs(&[SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256])
            .expect("signing prefs should be accepted");
    });
    let server = server_builder.build();

    let s = server.client().connect();
    let sa = s.ssl().peer_signature_algorithm().unwrap();
    assert_eq!(sa, SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256);
}

#[test]
fn set_signing_algorithm_prefs_ssl_rejects_unsatisfiable() {
    let mut server_builder = Server::builder();
    server_builder.should_error();
    server_builder.ssl_cb(|ssl| {
        ssl.set_signing_algorithm_prefs(&[SslSignatureAlgorithm::ED25519])
            .expect("signing prefs should be accepted by setter");
    });
    let server = server_builder.build();

    let _err = server.client().connect_err();
}
