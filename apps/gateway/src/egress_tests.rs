use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn without_ops_events_is_logs_exporter_only_and_survives_permit_loopback() {
    let normal = Policy::default();
    assert!(!normal.suppress_ops_events);
    let suppressed = normal.clone().without_ops_events();
    assert!(suppressed.suppress_ops_events);
    // permit_loopback (used to build every signal's resolver policy)
    // must not silently re-enable events for the logs exporter.
    assert!(suppressed.permit_loopback(true).suppress_ops_events);
    assert!(!normal.permit_loopback(true).suppress_ops_events);
}

#[test]
fn development_http_is_loopback_only_after_resolution() {
    let p = Policy::new(true, Networks::parse("test", "10.0.0.0/8").unwrap()).only_loopback();
    for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert!(p.allows(ip(addr)));
    }
    for addr in ["8.8.8.8", "10.0.0.1", "169.254.169.254"] {
        assert!(!p.allows(ip(addr)));
    }
}
#[test]
fn addresses_are_classified_strictly() {
    let strict = Policy::default();
    for refused in [
        "0.0.0.0",
        "169.254.169.254",
        "169.254.1.1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "fd00:ec2::254",
        "fe80::1",
        "224.0.0.1",
        "255.255.255.255",
        "240.0.0.1",
        "0.1.2.3",
        "192.0.0.8",
        "198.18.0.1",
        "192.0.2.1",
        "ff02::1",
        "::",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2001:0:4136:e378:8000:63bf:5601:5601",
        "2001:db8::1",
        "3fff::1",
        "2001:2::1",
        "fec0::1",
        "fd00:ec2::1",
        "100.100.100.200",
        "192.88.99.1",
    ] {
        assert_eq!(classify(ip(refused)), Class::Refused, "{refused}");
        assert!(!strict.allows(ip(refused)));
    }
    for private in [
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "fd12::1",
        "::ffff:10.0.0.1",
    ] {
        assert_eq!(classify(ip(private)), Class::Private, "{private}");
        assert!(!strict.allows(ip(private)), "{private}");
    }
    for loopback in ["127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1"] {
        assert_eq!(classify(ip(loopback)), Class::Loopback, "{loopback}");
        assert!(!strict.allows(ip(loopback)));
    }
    for public in [
        "8.8.8.8",
        "1.1.1.1",
        "100.128.0.1",
        "2606:4700::1111",
        "2a00:1450::1",
    ] {
        assert_eq!(classify(ip(public)), Class::Public, "{public}");
        assert!(strict.allows(ip(public)));
    }
}

/// #244: the IPv6 documentation range `3fff::/20` (RFC 9637) is refused,
/// but the rest of `3ff0::/12` (which the old `(s[0] & 0xfff0) ==
/// 0x3ff0` mask wrongly matched too) is ordinary global unicast and is
/// allowed. This intentionally changes egress's outcome for those
/// addresses: they were refused before #244 and are allowed after.
#[test]
fn issue_244_3fff_20_documentation_boundary() {
    let strict = Policy::default();
    for refused in ["3fff::1", "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff"] {
        assert_eq!(classify(ip(refused)), Class::Refused, "{refused}");
        assert!(!strict.allows(ip(refused)), "{refused}");
    }
    for allowed in ["3fff:1000::1", "3ff0::1", "3ffe:ffff::1", "3ff1:dead::1"] {
        assert_eq!(classify(ip(allowed)), Class::Public, "{allowed}");
        assert!(strict.allows(ip(allowed)), "{allowed}");
    }
}

#[test]
fn private_networks_and_loopback_need_explicit_approval() {
    let allow = Networks::parse(
        PRIVATE_ALLOW_ENV,
        "10.20.0.0/16, 100.64.0.0/10, fd00:1::/32",
    )
    .unwrap();
    let policy = Policy::new(false, allow.clone());
    assert!(policy.allows(ip("10.20.3.4")));
    assert!(
        !policy.allows(ip("10.21.0.1")),
        "outside the listed network"
    );
    assert!(policy.allows(ip("100.100.1.1")), "Tailscale, when listed");
    assert!(policy.allows(ip("fd00:1::5")));
    assert!(!policy.allows(ip("127.0.0.1")));
    // Listing a network never opens refused ranges.
    let everything = Policy::new(
        true,
        Networks::parse(PRIVATE_ALLOW_ENV, "0.0.0.0/0,::/0").unwrap(),
    );
    for refused in [
        "169.254.169.254",
        "fd00:ec2::254",
        "0.0.0.0",
        "224.0.0.1",
        "100.100.100.200",
    ] {
        assert!(!everything.allows(ip(refused)), "{refused}");
    }
    // IPv4-compatible forms match the IPv4 network they encode.
    assert!(policy.allows(ip("::10.20.3.4")));
    assert!(
        !Policy::new(false, Networks::parse(PRIVATE_ALLOW_ENV, "::/0").unwrap())
            .allows(ip("::10.20.3.4"))
    );
    assert!(
        Policy::new(true, Networks::default()).allows(ip("127.0.0.1")),
        "development loopback"
    );
    for bad in ["10.0.0.1/8", "10.0.0.0/33", "nope", "::ffff:10.0.0.0/104"] {
        assert!(Networks::parse(PRIVATE_ALLOW_ENV, bad).is_err(), "{bad}");
    }
}

#[test]
fn loopback_only_never_grants_access_and_survives_policy_derivation() {
    let strict = Policy::default().only_loopback();
    for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
        assert!(!strict.allows(ip(address)), "{address}");
    }
    let narrowed = Policy::new(
        true,
        Networks::parse(PRIVATE_ALLOW_ENV, "0.0.0.0/0,::/0").unwrap(),
    )
    .only_loopback();
    for policy in [
        narrowed.clone(),
        narrowed.permit_loopback(false),
        narrowed.permit_loopback(true),
        strict.permit_loopback(true),
    ] {
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(policy.allows(ip(address)), "{address}");
        }
        for address in [
            "8.8.8.8",
            "10.1.2.3",
            "fd12::1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
        ] {
            assert!(!policy.allows(ip(address)), "{address}");
        }
    }
    assert!(
        filter(&narrowed, Purpose::Telemetry, "empty.example", vec![])
            .unwrap_err()
            .to_string()
            .contains("could not resolve")
    );
}

#[test]
fn telemetry_literal_and_dns_policies_cannot_bypass_metadata_or_private_approval() {
    // #352: refuses Purpose::Telemetry destinations, which a `Capture`
    // session elsewhere asserts an exact count of; see
    // `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    let strict = Policy::default();
    let allowed = Policy::new(
        false,
        Networks::parse(PRIVATE_ALLOW_ENV, "10.20.0.0/16").unwrap(),
    );
    let url = reqwest::Url::parse("https://10.20.1.1:4318/v1/traces").unwrap();
    assert!(check_url(&strict, Purpose::Telemetry, &url).is_err());
    assert!(check_url(&allowed, Purpose::Telemetry, &url).is_ok());
    let sockets = |addresses: &[&str]| {
        addresses
            .iter()
            .map(|address| SocketAddr::new(ip(address), 4318))
            .collect()
    };
    assert_eq!(
        filter(
            &allowed,
            Purpose::Telemetry,
            "collector.invalid",
            sockets(&["10.20.1.1", "169.254.169.254", "10.21.1.1"])
        )
        .unwrap(),
        sockets(&["10.20.1.1"])
    );
    let all = Policy::new(
        true,
        Networks::parse(PRIVATE_ALLOW_ENV, "0.0.0.0/0,::/0").unwrap(),
    );
    assert!(
        filter(
            &all,
            Purpose::Telemetry,
            "collector.invalid",
            sockets(&[
                "169.254.169.254",
                "fd00:ec2::254",
                "::ffff:169.254.169.254",
                "64:ff9b::a9fe:a9fe"
            ])
        )
        .is_err()
    );
    assert!(
        filter(
            &strict,
            Purpose::Telemetry,
            "collector.invalid",
            sockets(&["127.0.0.1"])
        )
        .is_err()
    );
}

#[test]
fn ip_literal_urls_are_checked_and_hostnames_deferred() {
    let strict = Policy::default();
    let url = |s: &str| reqwest::Url::parse(s).unwrap();
    assert!(
        check_url(
            &strict,
            Purpose::Storage,
            &url("https://169.254.169.254/latest")
        )
        .is_err()
    );
    let error = check_url(&strict, Purpose::Oidc, &url("https://10.0.0.5/realm"))
        .unwrap_err()
        .to_string();
    assert!(error.contains(PRIVATE_ALLOW_ENV), "{error}");
    assert!(check_url(&strict, Purpose::Oidc, &url("https://[fd00:ec2::254]/")).is_err());
    assert!(check_url(&strict, Purpose::Provider, &url("https://8.8.8.8/")).is_ok());
    assert!(
        check_url(
            &strict,
            Purpose::Provider,
            &url("https://internal.example/")
        )
        .is_ok(),
        "checked at resolution"
    );
}

#[test]
fn mixed_answers_keep_the_allowed_addresses_and_count_only_total_refusal() {
    // Its own metric label: the counter is process-wide and tests run in parallel.
    let strict = Policy::default();
    let sock = |s: &str| SocketAddr::new(ip(s), 443);
    let before = crate::metrics::METRICS.egress_denied_count("smtp");
    // A rebinding-style answer: the private address is dropped, the public one kept.
    let kept = filter(
        &strict,
        Purpose::Smtp,
        "mixed.example",
        vec![sock("10.0.0.1"), sock("8.8.8.8"), sock("169.254.169.254")],
    )
    .unwrap();
    assert_eq!(kept, vec![sock("8.8.8.8")]);
    assert_eq!(
        crate::metrics::METRICS.egress_denied_count("smtp"),
        before,
        "a working connection is not a refusal"
    );
    assert!(
        filter(
            &strict,
            Purpose::Smtp,
            "private.example",
            vec![sock("10.0.0.1")]
        )
        .is_err()
    );
    assert_eq!(
        crate::metrics::METRICS.egress_denied_count("smtp"),
        before + 1
    );
    assert!(
        filter(&strict, Purpose::Smtp, "empty.example", vec![])
            .unwrap_err()
            .to_string()
            .contains("could not resolve")
    );
}

#[test]
fn configured_ip_literal_endpoints_are_checked_at_startup() {
    // #352: the Bedrock allowlist case below refuses a Purpose::Provider
    // destination; see `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    let strict = Policy::default();
    let env = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        }
    };
    assert!(check_configured_endpoints(&strict, env(&[])).is_ok());
    assert!(
        check_configured_endpoints(
            &strict,
            env(&[("GATEWAY_S3_ENDPOINT", "https://s3.example.org")])
        )
        .is_ok()
    );
    let error = check_configured_endpoints(
        &strict,
        env(&[("GATEWAY_S3_ENDPOINT", "http://10.1.2.3:9000")]),
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("storage") && error.contains(PRIVATE_ALLOW_ENV),
        "{error}"
    );
    assert!(
        check_configured_endpoints(
            &strict,
            env(&[(
                "GATEWAY_BEDROCK_ENDPOINT_ALLOWLIST",
                "https://bedrock.example.org, https://169.254.169.254"
            )])
        )
        .is_err()
    );
    let allowed = Policy::new(
        false,
        Networks::parse(PRIVATE_ALLOW_ENV, "10.0.0.0/8").unwrap(),
    );
    assert!(
        check_configured_endpoints(
            &allowed,
            env(&[("GATEWAY_S3_ENDPOINT", "http://10.1.2.3:9000")])
        )
        .is_ok()
    );
}

#[tokio::test]
async fn resolution_keeps_only_allowed_addresses() {
    // #352: refuses a Purpose::Provider destination; see
    // `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    // `localhost` resolves to loopback: refused unless development.
    let strict = Policy::default();
    let error = resolve(&strict, Purpose::Oidc, "localhost", 443)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("loopback"), "{error}");
    let development = Policy::new(true, Networks::default());
    let addrs = resolve(&development, Purpose::Oidc, "localhost", 443)
        .await
        .unwrap();
    assert!(
        addrs
            .iter()
            .all(|a| a.ip().is_loopback() && a.port() == 443)
    );
    // A literal resolves to itself and is filtered the same way.
    assert!(
        resolve(&strict, Purpose::Provider, "169.254.169.254", 80)
            .await
            .is_err()
    );
    let before = crate::metrics::METRICS.egress_denied_count("catalog");
    assert!(
        resolve(&strict, Purpose::Catalog, "10.9.9.9", 443)
            .await
            .is_err()
    );
    assert!(crate::metrics::METRICS.egress_denied_count("catalog") > before);
}

/// The resolver is what a real client connects through: a refused
/// address is never connected to, an allowed one is.
#[tokio::test]
async fn a_client_never_connects_to_a_refused_address() {
    // #352: refuses a Purpose::Provider destination; see
    // `log_capture_test`'s doc comment.
    let _lock = crate::log_capture_test::exclusive();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = accepted.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            // Read the request head before answering, as a real server does:
            // a response written before the request is read (then the socket
            // closed) is an unexpected message to hyper >= 1.12.
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .await;
        }
    });
    let client = |policy: Policy| {
        client_builder(resolver_with(Purpose::Provider, policy))
            .build()
            .unwrap()
    };
    let url = format!("http://localhost:{port}/");
    let before = crate::metrics::METRICS.egress_denied_count("provider");
    assert!(client(Policy::default()).get(&url).send().await.is_err());
    assert_eq!(
        accepted.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "never connected"
    );
    assert!(crate::metrics::METRICS.egress_denied_count("provider") > before);
    let ok = client(Policy::new(true, Networks::default()))
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 204);
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// #321 (GitHub issue #321, "Telemetry export: shared egress refusal
/// logs repeat and name the collector host"): a real HTTP client -
/// exactly the `reqwest::Client`/`Resolver` path every exporter and
/// provider adapter uses (`egress::client_builder` with
/// `egress::resolver_with`) - pointed at `localhost`, a real hostname
/// resolved by real DNS and refused by a strict (production-like)
/// policy (loopback needs `GATEWAY_ENV=development`), not a synthetic
/// address. Several repeated connection attempts against that same
/// refused destination - what a periodic OTLP exporter does on every
/// export interval - currently log the telemetry purpose's refusal
/// (naming the collector host and resolved address) on every single
/// attempt, instead of once on the transition into refusal. An
/// identical provider-purpose client must keep naming the host and
/// address on every attempt (unaffected).
///
/// #352: captured via `crate::log_capture_test::Capture`, not a
/// per-test thread-local subscriber - see that module's doc comment
/// for why (this test's DNS resolution runs on a Tokio blocking-pool
/// thread, which a thread-local capture would never see).
#[tokio::test]
async fn telemetry_refusal_is_transition_only_and_host_free_across_repeated_real_attempts() {
    let capture = crate::log_capture_test::Capture::start();
    let strict = Policy::default();
    let telemetry_client = client_builder(resolver_with(Purpose::Telemetry, strict.clone()))
        .build()
        .unwrap();
    let provider_client = client_builder(resolver_with(Purpose::Provider, strict))
        .build()
        .unwrap();

    for attempt in 0..4 {
        assert!(
            telemetry_client
                .get("http://localhost:4318/v1/traces")
                .send()
                .await
                .is_err(),
            "attempt {attempt}"
        );
        // An identical client for a different purpose: unaffected by #321.
        assert!(
            provider_client
                .get("http://localhost:9/")
                .send()
                .await
                .is_err(),
            "attempt {attempt}"
        );
    }

    let logged = capture.text();
    let telemetry_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"telemetry\""))
        .collect();
    assert_eq!(
        telemetry_warnings.len(),
        1,
        "4 repeated telemetry refusals of the same destination must log only the one transition into refusal: {logged}"
    );
    for forbidden in ["localhost", "\"host\"", "\"address\""] {
        assert!(
            !telemetry_warnings[0].contains(forbidden),
            "telemetry refusal must never name the destination (found {forbidden:?}): {}",
            telemetry_warnings[0]
        );
    }

    let provider_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"provider\""))
        .collect();
    assert_eq!(
        provider_warnings.len(),
        4,
        "provider refusal logging is unchanged: every attempt logs: {logged}"
    );
    for line in &provider_warnings {
        assert!(
            line.contains("localhost"),
            "provider refusal must still name the host: {line}"
        );
    }
}

/// #321: the recovery transition (a previously refused destination
/// becoming reachable again) logs its own one-time, host-free warning,
/// and further successful attempts after that stay silent. Exercised
/// directly against the shared partition/transition logic
/// (`filter_tracked`) with synthetic addresses: the refusal transition
/// and the real-DNS, real-client path are already covered above by
/// `telemetry_refusal_is_transition_only_and_host_free_across_repeated_real_attempts`;
/// this test only needs to prove the pure recovery state machine.
/// #352: captured via `crate::log_capture_test::Capture`, see its doc
/// comment.
#[test]
fn telemetry_recovery_logs_one_host_free_transition_warning() {
    let capture = crate::log_capture_test::Capture::start();
    let refused = SocketAddr::new(ip("127.0.0.1"), 4318);
    let allowed = SocketAddr::new(ip("8.8.8.8"), 4318);
    let transition = AtomicBool::new(false);

    // Three repeated refusals of the same (synthetic) destination: one
    // transition warning only.
    for attempt in 0..3 {
        assert!(
            filter_tracked(
                &Policy::default(),
                Purpose::Telemetry,
                "collector.invalid",
                vec![refused],
                &transition
            )
            .is_err(),
            "attempt {attempt}"
        );
    }
    // Recovery: the same destination is now reachable. The first
    // success logs the recovery transition; further successes stay
    // silent.
    for attempt in 0..3 {
        assert!(
            filter_tracked(
                &Policy::default(),
                Purpose::Telemetry,
                "collector.invalid",
                vec![allowed],
                &transition
            )
            .is_ok(),
            "attempt {attempt}"
        );
    }

    let logged = capture.text();
    let telemetry_warnings: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"telemetry\""))
        .collect();
    assert_eq!(
        telemetry_warnings.len(),
        2,
        "exactly one refusal transition and one recovery transition, never one per attempt: {logged}"
    );
    for line in &telemetry_warnings {
        for forbidden in ["127.0.0.1", "8.8.8.8", "collector.invalid"] {
            assert!(!line.contains(forbidden), "{forbidden} leaked: {line}");
        }
    }
}

/// A mixed DNS answer still emits a partial-refusal DEBUG log. The
/// telemetry log omits the collector host and refused address.
/// The provider log retains both fields.
#[test]
fn telemetry_partial_drop_is_destination_free_but_provider_partial_drop_still_names_it() {
    let capture = crate::log_capture_test::Capture::start();
    let refused = SocketAddr::new(ip("127.0.0.1"), 4318);
    let allowed = SocketAddr::new(ip("8.8.8.8"), 4318);
    assert!(
        filter_tracked(
            &Policy::default(),
            Purpose::Telemetry,
            "collector.invalid",
            vec![allowed, refused],
            &AtomicBool::new(false)
        )
        .is_ok()
    );
    assert!(
        filter_tracked(
            &Policy::default(),
            Purpose::Provider,
            "collector.invalid",
            vec![allowed, refused],
            &AtomicBool::new(false)
        )
        .is_ok()
    );

    let logged = capture.text();
    let telemetry_drops: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"telemetry\""))
        .collect();
    assert_eq!(
        telemetry_drops.len(),
        1,
        "one partial-drop debug line: {logged}"
    );
    for forbidden in ["127.0.0.1", "collector.invalid", "\"host\"", "\"address\""] {
        assert!(
            !telemetry_drops[0].contains(forbidden),
            "telemetry partial-drop must not name the destination (found {forbidden:?}): {}",
            telemetry_drops[0]
        );
    }

    let provider_drops: Vec<&str> = logged
        .lines()
        .filter(|line| line.contains("\"purpose\":\"provider\""))
        .collect();
    assert_eq!(provider_drops.len(), 1, "{logged}");
    assert!(
        provider_drops[0].contains("127.0.0.1") && provider_drops[0].contains("collector.invalid"),
        "provider partial-drop logging is unchanged: {}",
        provider_drops[0]
    );
}
