use super::*;

fn lookup(pairs: Vec<(&'static str, String)>) -> impl Fn(&str) -> Option<String> {
    move |name: &str| {
        pairs
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
    }
}

/// #107: syslog over TLS is the one alternative destination, TLS only,
/// with its trust and client identity read from files at startup.
#[test]
fn syslog_configuration_is_one_destination_tls_only_with_files_read_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, contents: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_string_lossy().into_owned()
    };
    let ca = file("ca.pem", pki::CA);
    let cert = file("client.pem", pki::CLIENT_CERT);
    let key = file("client.key", pki::CLIENT_KEY);
    // Contents that must never appear in an error message.
    const MARK: &str = "Zm9vYmFyU0VDUkVUTUFSSw";
    let bad = file(
        "bad.pem",
        &format!("-----BEGIN CERTIFICATE-----\n{MARK}\n-----END CERTIFICATE-----\n"),
    );
    let junk = file("junk.pem", &format!("{MARK} not a PEM file"));
    let bad_key = file(
        "bad.key",
        &format!("-----BEGIN PRIVATE KEY-----\n{MARK}\n-----END PRIVATE KEY-----\n"),
    );
    let missing = dir
        .path()
        .join("missing.pem")
        .to_string_lossy()
        .into_owned();
    let syslog = |url: &str| (SYSLOG_URL_ENV, url.to_owned());

    // A destination, default port 6514, the public roots.
    let exp = Setting::from_lookup(lookup(vec![syslog("syslog+tls://SIEM.example.org")]), false)
        .unwrap()
        .exporter()
        .unwrap();
    assert_eq!(
        (exp.transport(), exp.host()),
        ("syslog", "siem.example.org")
    );
    let Transport::Syslog(s) = &exp.transport else {
        panic!("syslog")
    };
    assert_eq!(s.port, 6514);
    // A private CA and a client identity, read from files.
    let exp = Setting::from_lookup(
        lookup(vec![
            syslog("syslog+tls://127.0.0.1:1514"),
            (SYSLOG_CA_FILE_ENV, ca.clone()),
            (SYSLOG_CLIENT_CERT_FILE_ENV, cert.clone()),
            (SYSLOG_CLIENT_KEY_FILE_ENV, key.clone()),
        ]),
        true,
    )
    .unwrap()
    .exporter()
    .unwrap();
    let Transport::Syslog(s) = &exp.transport else {
        panic!("syslog")
    };
    assert_eq!((exp.host(), s.port), ("127.0.0.1", 1514));
    let debug = format!("{exp:?}");
    assert!(debug.contains("syslog") && debug.contains("127.0.0.1"));
    for secret in [
        &pki::CLIENT_KEY[28..60],
        &pki::CLIENT_CERT[28..60],
        &pki::CA[28..60],
        "PRIVATE",
    ] {
        assert!(!debug.contains(secret), "no key material in Debug output");
    }
    // The webhook's Debug says which transport it is, still without the secret.
    let webhook = Exporter::new("https://siem.example.org/x", vec![b's'; 32], false)
        .unwrap()
        .unwrap();
    assert_eq!(webhook.transport(), "webhook");
    assert!(format!("{webhook:?}").contains("webhook"));

    // Only an explicit `off`, in either variable, turns export off.
    for pairs in [
        vec![syslog("off")],
        vec![syslog(" off "), (URL_ENV, "off".into())],
    ] {
        assert!(matches!(
            Setting::from_lookup(lookup(pairs), false).unwrap(),
            Setting::Off
        ));
    }
    let webhook_dest = || {
        vec![
            (URL_ENV, "https://siem.example.org".to_owned()),
            (SECRET_ENV_ENV, "AUDIT_SECRET".to_owned()),
            ("AUDIT_SECRET", "s".repeat(32)),
        ]
    };
    let with = |mut pairs: Vec<(&'static str, String)>, extra: Vec<(&'static str, String)>| {
        pairs.extend(extra);
        pairs
    };
    for (pairs, why) in [
        (
            with(
                webhook_dest(),
                vec![syslog("syslog+tls://siem.example.org")],
            ),
            "both destinations",
        ),
        (
            vec![
                (URL_ENV, "off".into()),
                syslog("syslog+tls://siem.example.org"),
            ],
            "off plus syslog",
        ),
        (
            with(webhook_dest(), vec![syslog("off")]),
            "webhook plus off",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                ("AUDIT_SECRET", "s".repeat(32)),
            ],
            "the webhook secret with only syslog",
        ),
        (
            with(webhook_dest(), vec![(SYSLOG_CA_FILE_ENV, ca.clone())]),
            "syslog files with the webhook",
        ),
        (
            vec![(SYSLOG_CA_FILE_ENV, ca.clone())],
            "syslog files without a URL",
        ),
        (
            vec![syslog("syslog://siem.example.org")],
            "plaintext syslog",
        ),
        (vec![syslog("tcp://siem.example.org:514")], "tcp"),
        (vec![syslog("udp://siem.example.org:514")], "udp"),
        (vec![syslog("syslog+tls://siem.example.org/path")], "a path"),
        (
            vec![syslog("syslog+tls://user:pw@siem.example.org")],
            "credentials",
        ),
        (vec![syslog("syslog+tls://siem.example.org:0")], "port 0"),
        (
            vec![syslog("syslog+tls://siem.example.org:99999")],
            "port too large",
        ),
        (vec![syslog("syslog+tls://")], "no host"),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CA_FILE_ENV, missing.clone()),
            ],
            "missing CA file",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CA_FILE_ENV, bad.clone()),
            ],
            "bad CA file",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CA_FILE_ENV, junk.clone()),
            ],
            "no certificate in the CA file",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CLIENT_CERT_FILE_ENV, cert.clone()),
            ],
            "certificate without key",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CLIENT_KEY_FILE_ENV, key.clone()),
            ],
            "key without certificate",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CLIENT_CERT_FILE_ENV, cert.clone()),
                (SYSLOG_CLIENT_KEY_FILE_ENV, bad_key.clone()),
            ],
            "bad key file",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CLIENT_CERT_FILE_ENV, junk.clone()),
                (SYSLOG_CLIENT_KEY_FILE_ENV, key.clone()),
            ],
            "bad certificate file",
        ),
        (
            vec![
                syslog("syslog+tls://siem.example.org"),
                (SYSLOG_CLIENT_CERT_FILE_ENV, cert.clone()),
                (SYSLOG_CLIENT_KEY_FILE_ENV, cert.clone()),
            ],
            "a certificate as the key",
        ),
    ] {
        let error = match Setting::from_lookup(lookup(pairs), false) {
            Ok(_) => panic!("{why}: accepted"),
            Err(error) => format!("{error:#}"),
        };
        assert!(!error.contains(MARK), "{why}: file contents in the error");
        assert!(
            !error.contains(&pki::CLIENT_KEY[28..60]),
            "{why}: key in the error"
        );
        assert!(
            !error.contains(&pki::CLIENT_CERT[28..60]),
            "{why}: certificate in the error"
        );
    }
}

/// RFC 5424 MSGID: at most 32 printable ASCII characters (33 to 126).
#[test]
fn syslog_message_ids_and_frames_follow_rfc_5424_and_5425() {
    assert_eq!(msgid("key.revoked"), "key.revoked");
    assert_eq!(msgid("a b\tc\u{e9}d"), "a_b_c_d");
    assert_eq!(msgid(&"x".repeat(40)).len(), 32);
    assert_eq!(msgid(""), "-");
    let at = gateway_datetime_compat::http::parse_rfc3339("2026-10-14T01:02:03.456789Z").unwrap();
    let installation = Uuid::nil();
    let frame = frame(at, installation, "test", &json!({"a":"\u{e9}"}));
    let text = String::from_utf8(frame).unwrap();
    let message = format!(
        "<109>1 2026-10-14T01:02:03.456Z {installation} open-model-gateway - test - {{\"a\":\"\u{e9}\"}}"
    );
    // The octet count is bytes, not characters.
    assert_eq!(text, format!("{} {message}", message.len()));
    assert_ne!(message.len(), message.chars().count());
}

#[test]
fn hmac_matches_rfc_4231() {
    // Test cases 1, 2 and 6 (a key longer than the block).
    assert_eq!(
        hex::encode(hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(
        hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex::encode(hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
    assert_eq!(
        sign(b"secret", 1_700_000_000, b"{}"),
        format!(
            "t=1700000000,v1={}",
            hex::encode(hmac_sha256(b"secret", b"1700000000.{}"))
        )
    );
}

#[test]
fn configuration_is_operator_only_and_strict() {
    // #352: the "metadata address" case below refuses a Purpose::Audit
    // destination; see `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    let secret = "s".repeat(32);
    let env = |pairs: Vec<(&'static str, String)>| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.clone())
        }
    };
    assert!(
        matches!(
            Setting::from_lookup(env(vec![]), false).unwrap(),
            Setting::Unset
        ),
        "unset: no export"
    );
    let ok = Setting::from_lookup(
        env(vec![
            (URL_ENV, "https://siem.example.org/ingest?token=x".into()),
            (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
            ("AUDIT_SECRET", secret.clone()),
        ]),
        false,
    )
    .unwrap()
    .exporter()
    .unwrap();
    assert_eq!(ok.host(), "siem.example.org");
    assert!(
        !format!("{ok:?}").contains(&secret),
        "the secret is never printed"
    );
    for (pairs, why) in [
        (
            vec![(URL_ENV, "https://siem.example.org".into())],
            "no secret",
        ),
        (
            vec![(SECRET_ENV_ENV, "AUDIT_SECRET".into())],
            "secret without URL",
        ),
        (
            vec![
                (URL_ENV, "https://siem.example.org".into()),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
            ],
            "secret variable unset",
        ),
        (
            vec![
                (URL_ENV, "https://siem.example.org".into()),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                ("AUDIT_SECRET", "short".into()),
            ],
            "short secret",
        ),
        (
            vec![
                (URL_ENV, "http://siem.example.org".into()),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                ("AUDIT_SECRET", secret.clone()),
            ],
            "plain http",
        ),
        (
            vec![
                (URL_ENV, "https://user:pw@siem.example.org".into()),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                ("AUDIT_SECRET", secret.clone()),
            ],
            "credentials",
        ),
        (
            vec![
                (URL_ENV, "https://169.254.169.254/".into()),
                (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                ("AUDIT_SECRET", secret.clone()),
            ],
            "metadata address",
        ),
        (
            vec![
                (URL_ENV, "https://siem.example.org".into()),
                (SECRET_ENV_ENV, "lower".into()),
                ("lower", secret.clone()),
            ],
            "bad variable name",
        ),
    ] {
        assert!(Setting::from_lookup(env(pairs), false).is_err(), "{why}");
    }
    assert!(
        Exporter::new("http://127.0.0.1:9/", secret.into_bytes(), true)
            .unwrap()
            .is_some(),
        "development loopback"
    );

    // Reject a signing-secret variable that is reserved or available to a
    // Platform Admin through the provider secret allowlist.
    let base = |name: &'static str, extra: Vec<(&'static str, String)>| {
        let mut pairs = vec![
            (URL_ENV, "https://siem.example.org".to_owned()),
            (SECRET_ENV_ENV, name.to_owned()),
            (name, "s".repeat(32)),
        ];
        pairs.extend(extra);
        pairs
    };
    for (pairs, why) in [
        (
            base(
                "AUDIT_SECRET",
                vec![(
                    "GATEWAY_SECRET_ENV_ALLOWLIST",
                    "OPENAI_API_KEY, AUDIT_SECRET".into(),
                )],
            ),
            "provider allowlist",
        ),
        (
            base(
                "AUDIT_SECRET",
                vec![(crate::email::SMTP_ALLOWLIST_VAR, "AUDIT_SECRET".into())],
            ),
            "SMTP allowlist",
        ),
        (base("OPENAI_API_KEY", vec![]), "reserved key"),
        (base("GATEWAY_SCIM_TOKEN", vec![]), "GATEWAY_ prefix"),
        (base("AWS_SECRET_ACCESS_KEY", vec![]), "AWS_ prefix"),
    ] {
        let error = Setting::from_lookup(env(pairs), false)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains(SECRET_ENV_ENV), "{why}: {error}");
    }
    assert!(
        matches!(
            Setting::from_lookup(env(vec![(URL_ENV, " off ".into())]), false).unwrap(),
            Setting::Off
        ),
        "explicit off"
    );
}

#[test]
fn backoff_doubles_up_to_five_minutes() {
    assert_eq!(backoff(0), 1.0);
    assert_eq!(backoff(3), 8.0);
    assert_eq!(backoff(8), 256.0);
    assert_eq!(backoff(9), 300.0);
    assert_eq!(backoff(1000), 300.0);
}

/// #108: OTLP/HTTP is the third destination, one at a time. Its headers
/// come from a variable named under the webhook secret's rules, are
/// checked at startup and never printed; `OTEL_*` is never read.
#[test]
fn otlp_configuration_is_one_destination_with_checked_headers_and_no_otel_variables() {
    // #352: the "metadata address" case below refuses a
    // Purpose::AuditOtlp destination; see `log_capture_test`'s doc
    // comment.
    let _lock = crate::log_capture_test::exclusive();
    // A header value that must never appear in Debug output or an error.
    const TOKEN: &str = "c2VjcmV0LWNvbGxlY3Rvci10b2tlbg";
    let otlp = |url: &str| (OTLP_URL_ENV, url.to_owned());
    let headers = |value: &str| {
        vec![
            (OTLP_HEADERS_ENV_ENV, "AUDIT_OTLP_HEADERS".to_owned()),
            ("AUDIT_OTLP_HEADERS", value.to_owned()),
        ]
    };
    let with = |mut pairs: Vec<(&'static str, String)>, extra: Vec<(&'static str, String)>| {
        pairs.extend(extra);
        pairs
    };
    let otel = || {
        vec![
            (
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "https://telemetry.example.org".to_owned(),
            ),
            (
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "https://telemetry.example.org/v1/logs".to_owned(),
            ),
            ("OTEL_EXPORTER_OTLP_HEADERS", "x-telemetry=1".to_owned()),
        ]
    };

    // A destination with headers; the operational OTEL_* settings are
    // never even looked up.
    let read = std::cell::RefCell::new(Vec::<String>::new());
    let get = lookup(with(
        with(
            vec![otlp("https://Collector.example.org:4318/v1/logs")],
            headers(&format!(
                " Authorization = Bearer {TOKEN} ,X-Scope-OrgID=audit"
            )),
        ),
        otel(),
    ));
    let exp = Setting::from_lookup(
        |name| {
            read.borrow_mut().push(name.to_owned());
            get(name)
        },
        false,
    )
    .unwrap()
    .exporter()
    .unwrap();
    assert_eq!(
        (exp.transport(), exp.host()),
        ("otlp", "collector.example.org")
    );
    let Transport::Otlp(o) = &exp.transport else {
        panic!("otlp")
    };
    assert_eq!(o.url.as_str(), "https://collector.example.org:4318/v1/logs");
    assert_eq!(o.headers.len(), 2);
    assert_eq!(
        o.headers["authorization"],
        format!("Bearer {TOKEN}").as_str()
    );
    assert_eq!(o.headers["x-scope-orgid"], "audit");
    assert!(o.headers.values().all(|v| v.is_sensitive()));
    let debug = format!("{exp:?}");
    assert!(debug.contains("otlp"));
    assert!(
        !debug.contains(TOKEN) && !debug.contains("audit\"") && !debug.contains("Bearer"),
        "no header value in Debug output"
    );
    assert!(
        read.borrow().iter().all(|name| !name.starts_with("OTEL_")),
        "{:?}",
        read.borrow()
    );
    // OTEL_* alone is no audit destination.
    assert!(matches!(
        Setting::from_lookup(lookup(otel()), false).unwrap(),
        Setting::Unset
    ));
    // Headers are optional; plain HTTP only to loopback in development.
    let exp = Setting::from_lookup(lookup(vec![otlp("http://127.0.0.1:4318/v1/logs")]), true)
        .unwrap()
        .exporter()
        .unwrap();
    let Transport::Otlp(o) = &exp.transport else {
        panic!("otlp")
    };
    assert!(o.headers.is_empty());

    // Only an explicit `off` turns export off, in any of the three.
    for pairs in [
        vec![otlp("off")],
        vec![
            otlp(" off "),
            (URL_ENV, "off".into()),
            (SYSLOG_URL_ENV, "off".into()),
        ],
    ] {
        assert!(matches!(
            Setting::from_lookup(lookup(pairs), false).unwrap(),
            Setting::Off
        ));
    }
    // `off` with a leftover transport setting is refused: it would do nothing.
    for extra in [
        headers("X-Token=1"),
        vec![(SECRET_ENV_ENV, "AUDIT_SECRET".to_owned())],
        vec![(SYSLOG_CA_FILE_ENV, "/etc/ca.pem".to_owned())],
    ] {
        assert!(Setting::from_lookup(lookup(with(vec![otlp("off")], extra)), false).is_err());
    }
    let collector = || otlp("https://collector.example.org/v1/logs");
    let webhook = || {
        vec![
            (URL_ENV, "https://siem.example.org".to_owned()),
            (SECRET_ENV_ENV, "AUDIT_SECRET".to_owned()),
            ("AUDIT_SECRET", "s".repeat(32)),
        ]
    };
    let syslog = || (SYSLOG_URL_ENV, "syslog+tls://siem.example.org".to_owned());
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pki::CA).unwrap();
    let ca = (SYSLOG_CA_FILE_ENV, ca.to_string_lossy().into_owned());
    let good = || headers(&format!("Authorization=Bearer {TOKEN}"));
    let too_many = (0..17)
        .map(|i| format!("X-H{i}={TOKEN}"))
        .collect::<Vec<_>>()
        .join(",");
    for (pairs, why, header_error) in [
        (
            with(webhook(), vec![collector()]),
            "webhook and OTLP",
            false,
        ),
        (vec![syslog(), collector()], "syslog and OTLP", false),
        (
            with(webhook(), vec![syslog(), collector()]),
            "all three",
            false,
        ),
        (
            vec![(URL_ENV, "off".into()), collector()],
            "webhook off plus OTLP",
            false,
        ),
        (
            vec![collector(), (SYSLOG_URL_ENV, "off".into())],
            "OTLP plus syslog off",
            false,
        ),
        (
            with(webhook(), vec![otlp("off")]),
            "webhook plus OTLP off",
            false,
        ),
        (
            with(
                vec![collector()],
                vec![
                    (SECRET_ENV_ENV, "AUDIT_SECRET".into()),
                    ("AUDIT_SECRET", "s".repeat(32)),
                ],
            ),
            "the webhook secret with OTLP",
            false,
        ),
        (
            vec![collector(), ca.clone()],
            "syslog files with OTLP",
            false,
        ),
        (good(), "headers without the OTLP URL", true),
        (with(webhook(), good()), "headers with the webhook", true),
        (with(vec![syslog()], good()), "headers with syslog", true),
        (
            vec![otlp("http://collector.example.org/v1/logs")],
            "plain http",
            false,
        ),
        (
            vec![otlp("http://127.0.0.1:4318/v1/logs")],
            "plain http to loopback outside development",
            false,
        ),
        (
            vec![otlp("https://user:pw@collector.example.org/v1/logs")],
            "credentials",
            false,
        ),
        (
            vec![otlp("https://collector.example.org/v1/logs#x")],
            "a fragment",
            false,
        ),
        (
            vec![otlp("https://169.254.169.254/v1/logs")],
            "metadata address",
            false,
        ),
        (vec![otlp("collector:4318")], "not a URL", false),
        (
            vec![
                collector(),
                (OTLP_HEADERS_ENV_ENV, "AUDIT_OTLP_HEADERS".into()),
            ],
            "the headers variable unset",
            true,
        ),
        (
            with(vec![collector()], headers("")),
            "no headers in the variable",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("Authorization {TOKEN}")),
            ),
            "not Key=Value",
            true,
        ),
        (
            with(vec![collector()], headers(&format!("X Token={TOKEN}"))),
            "a space in the name",
            true,
        ),
        (
            with(vec![collector()], headers(&format!("X-Token:={TOKEN}"))),
            "a colon in the name",
            true,
        ),
        (
            with(vec![collector()], headers(&format!("={TOKEN}"))),
            "an empty name",
            true,
        ),
        (
            with(vec![collector()], headers("X-Token=")),
            "an empty value",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("X-Token={TOKEN}\r\nX-Injected: 1")),
            ),
            "CR/LF in a value",
            true,
        ),
        (
            with(vec![collector()], headers(&format!("X-Token={TOKEN}\n"))),
            "LF in a value",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("X-Token={TOKEN}\u{e9}")),
            ),
            "a non-ASCII value",
            true,
        ),
        (
            with(vec![collector()], headers(&too_many)),
            "more than 16 headers",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("Content-Type=text/plain,X-Token={TOKEN}")),
            ),
            "content-type",
            true,
        ),
        (
            with(vec![collector()], headers(&format!("HOST={TOKEN}"))),
            "host",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("Transfer-Encoding=chunked,X-Token={TOKEN}")),
            ),
            "transfer-encoding",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("Connection=close,X-Token={TOKEN}")),
            ),
            "connection",
            true,
        ),
        (
            with(
                vec![collector()],
                headers(&format!("content-length=1,X-Token={TOKEN}")),
            ),
            "content-length",
            true,
        ),
    ] {
        let error = match Setting::from_lookup(lookup(pairs), false) {
            Ok(_) => panic!("{why}: accepted"),
            Err(error) => format!("{error:#} {error:?}"),
        };
        assert!(!error.contains(TOKEN), "{why}: header value in the error");
        if header_error {
            assert!(
                error.contains(OTLP_HEADERS_ENV_ENV),
                "{why}: names the setting"
            );
        }
    }
    // Exactly 16 headers are fine.
    let sixteen = (0..16)
        .map(|i| format!("X-H{i}={TOKEN}"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        Setting::from_lookup(lookup(with(vec![collector()], headers(&sixteen))), false).is_ok()
    );

    // The headers variable follows the webhook secret's naming rules
    // (one shared check): a Platform Admin must not be able to read it
    // through a provider connection or the SMTP relay.
    let named = |name: &'static str, extra: Vec<(&'static str, String)>| {
        with(
            vec![
                collector(),
                (OTLP_HEADERS_ENV_ENV, name.to_owned()),
                (name, format!("Authorization=Bearer {TOKEN}")),
            ],
            extra,
        )
    };
    for (pairs, why) in [
        (
            named(
                "AUDIT_OTLP_HEADERS",
                vec![(
                    "GATEWAY_SECRET_ENV_ALLOWLIST",
                    "OPENAI_API_KEY, AUDIT_OTLP_HEADERS".into(),
                )],
            ),
            "provider allowlist",
        ),
        (
            named(
                "AUDIT_OTLP_HEADERS",
                vec![(
                    crate::email::SMTP_ALLOWLIST_VAR,
                    "AUDIT_OTLP_HEADERS".into(),
                )],
            ),
            "SMTP allowlist",
        ),
        (named("OPENAI_API_KEY", vec![]), "reserved key"),
        (named("GATEWAY_SCIM_TOKEN", vec![]), "GATEWAY_ prefix"),
        (named("AWS_SECRET_ACCESS_KEY", vec![]), "AWS_ prefix"),
        (named("lower_case", vec![]), "lower case"),
    ] {
        let error = Setting::from_lookup(lookup(pairs), false)
            .err()
            .map(|e| format!("{e:#}"))
            .unwrap_or_default();
        assert!(
            error.contains(OTLP_HEADERS_ENV_ENV),
            "{why}: names the setting"
        );
        assert!(!error.contains(TOKEN), "{why}: header value in the error");
    }
}

/// #108: the collector's acknowledgement. Anything but a positive
/// `rejectedLogRecords` (or a body that isn't JSON) rejects nothing.
#[test]
fn otlp_rejected_records_are_read_from_the_partial_success() {
    for (body, rejected) in [
        ("", 0),
        ("{}", 0),
        ("not json", 0),
        (r#"{"partialSuccess":{}}"#, 0),
        (r#"{"partialSuccess":{"rejectedLogRecords":"0"}}"#, 0),
        (r#"{"partialSuccess":{"rejectedLogRecords":-3}}"#, 0),
        (
            r#"{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"x"}}"#,
            2,
        ),
        (r#"{"partialSuccess":{"rejectedLogRecords":3}}"#, 3),
    ] {
        assert_eq!(rejected_records(body.as_bytes()), rejected, "{body}");
    }
}

/// The OTLP audit collector uses the strict HTTPS client with
/// `Purpose::AuditOtlp`. Real resolution of localhost exercises DNS refusal:
/// the reused client logs it once without the host. Webhook refusal logs
/// name the host on each attempt.
///
/// Capture includes events from the DNS resolver's blocking thread.
#[tokio::test]
async fn otlp_audit_refusals_are_transition_only_and_host_free_but_webhook_refusals_still_name_the_host()
 {
    let capture = crate::log_capture_test::Capture::start();
    let otlp = Exporter::otlp("https://localhost/v1/logs", None, false).unwrap();
    let webhook = Exporter::new("https://localhost/x", vec![b's'; MIN_SECRET_BYTES], false)
        .unwrap()
        .unwrap();

    for attempt in 0..3 {
        assert!(
            otlp.send(Payload::Test {
                installation: Uuid::new_v4()
            })
            .await
            .is_err(),
            "attempt {attempt}"
        );
        assert!(
            webhook
                .send(Payload::Test {
                    installation: Uuid::new_v4()
                })
                .await
                .is_err(),
            "attempt {attempt}"
        );
    }

    let logged = capture.text();
    let otlp_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"audit_otlp\""))
        .collect();
    assert_eq!(
        otlp_warnings.len(),
        1,
        "3 repeated OTLP-audit refusals of the same destination must log only the one transition into refusal: {logged}"
    );
    for forbidden in ["localhost", "\"host\"", "\"address\""] {
        assert!(
            !otlp_warnings[0].contains(forbidden),
            "OTLP audit refusal must never name the destination (found {forbidden:?}): {}",
            otlp_warnings[0]
        );
    }

    let webhook_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"audit\""))
        .collect();
    assert_eq!(
        webhook_warnings.len(),
        3,
        "webhook refusal logging is unchanged: every attempt logs: {logged}"
    );
    for line in &webhook_warnings {
        assert!(
            line.contains("localhost"),
            "webhook refusal must still name the host: {line}"
        );
    }
}

/// The per-delivery logger emits host-free OTLP warnings on transitions
/// into and out of failure. Idle leaves the failure state unchanged.
/// Webhook warnings name the host on every failure.
#[test]
fn otlp_delivery_log_is_transition_only_and_host_free_but_webhook_delivery_log_still_names_the_host()
 {
    let capture = crate::log_capture_test::Capture::start();
    let otlp = Exporter::otlp("https://collector.example.org/v1/logs", None, false).unwrap();
    let webhook = Exporter::new(
        "https://siem.example.org/x",
        vec![b's'; MIN_SECRET_BYTES],
        false,
    )
    .unwrap()
    .unwrap();
    let otlp_failing = Cell::new(false);
    let webhook_failing = Cell::new(false);

    // Idle (still backing off, nothing attempted) must never be treated
    // as a recovery.
    log_delivery_outcome(&Outcome::Idle, &otlp, &otlp_failing);
    assert!(!otlp_failing.get(), "Idle must not set the failing flag");

    for attempt in 0..3 {
        log_delivery_outcome(&Outcome::Failed("connection"), &otlp, &otlp_failing);
        log_delivery_outcome(&Outcome::Failed("connection"), &webhook, &webhook_failing);
        assert!(otlp_failing.get(), "attempt {attempt}");
    }
    // Idle while already failing (still backing off) must not log a
    // false recovery or clear the flag.
    log_delivery_outcome(&Outcome::Idle, &otlp, &otlp_failing);
    assert!(
        otlp_failing.get(),
        "Idle while backing off must not clear the failing flag"
    );

    log_delivery_outcome(&Outcome::Delivered(1), &otlp, &otlp_failing);
    assert!(!otlp_failing.get(), "a real delivery clears the flag");
    log_delivery_outcome(&Outcome::Delivered(1), &otlp, &otlp_failing);
    log_delivery_outcome(&Outcome::Delivered(1), &webhook, &webhook_failing);

    let logged = capture.text();
    let otlp_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"transport\":\"otlp\""))
        .collect();
    assert_eq!(
        otlp_warnings.len(),
        2,
        "one failure transition and one recovery transition, never one per attempt or on Idle: {logged}"
    );
    for line in &otlp_warnings {
        for forbidden in ["collector.example.org", "\"host\""] {
            assert!(!line.contains(forbidden), "{forbidden} leaked: {line}");
        }
    }

    let webhook_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"transport\":\"webhook\""))
        .collect();
    assert_eq!(
        webhook_warnings.len(),
        3,
        "webhook delivery-failure logging is unchanged: every failed attempt logs: {logged}"
    );
    for line in &webhook_warnings {
        assert!(
            line.contains("siem.example.org"),
            "webhook failure must still name the host: {line}"
        );
    }
}
