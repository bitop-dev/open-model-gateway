//! #203, release N+1: every range the issue lists is refused for approvals,
//! at its first and last address with its neighbours untouched, through every
//! encoding that carries the same IPv4 address, and loading any such approval
//! fails (startup refuses the whole configuration). Controls prove ordinary
//! approvals are unaffected.
use super::*;

/// (first, last, just below, just above, category) of each listed range.
type Row = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn ranges() -> Vec<Row> {
    vec![
        (
            "198.18.0.0",
            "198.19.255.255",
            "198.17.255.255",
            "198.20.0.0",
            "benchmarking",
        ),
        (
            "192.0.0.0",
            "192.0.0.255",
            "191.255.255.255",
            "192.0.1.0",
            "IETF protocol assignments",
        ),
        (
            "192.88.99.0",
            "192.88.99.255",
            "192.88.98.255",
            "192.88.100.0",
            "deprecated 6to4 relay",
        ),
        (
            "192.0.2.0",
            "192.0.2.255",
            "192.0.1.255",
            "192.0.3.0",
            "documentation",
        ),
        (
            "198.51.100.0",
            "198.51.100.255",
            "198.51.99.255",
            "198.51.101.0",
            "documentation",
        ),
        (
            "203.0.113.0",
            "203.0.113.255",
            "203.0.112.255",
            "203.0.114.0",
            "documentation",
        ),
        (
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "documentation",
        ),
        (
            "3fff::",
            "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:1000::",
            "documentation",
        ),
        (
            "2001:2::",
            "2001:2:0:ffff:ffff:ffff:ffff:ffff",
            "2001:1:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:2:1::",
            "benchmarking",
        ),
        (
            "fd00:ec2::",
            "fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd00:ec1:ffff:ffff:ffff:ffff:ffff:ffff",
            "fd00:ec3::",
            "AWS metadata range (fd00:ec2::/32)",
        ),
    ]
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The JSON for one approval of `address` at `scheme` (a literal host,
/// or a DNS name when `named`).
fn approval(scheme: &str, address: &str, named: bool) -> String {
    let host = if named {
        "models.internal".to_owned()
    } else if address.contains(':') {
        format!("[{address}]")
    } else {
        address.to_owned()
    };
    serde_json::json!([{"endpoint": format!("{scheme}://{host}/v1"), "addresses": [address]}])
        .to_string()
}

#[test]
fn each_listed_range_is_refused_at_both_ends_in_every_setting() {
    for (first, last, _, _, _) in ranges() {
        for address in [first, last] {
            for development in [false, true] {
                for http in [false, true] {
                    assert!(
                        !allowed(ip(address), development, http),
                        "{address} development={development} http={http}"
                    );
                }
            }
        }
    }
}

/// The addresses just outside each range keep their exact decision:
/// accepted over HTTPS (public, or unique-local), and over plain HTTP
/// only when private (unique-local).
#[test]
fn the_neighbours_of_each_range_keep_their_decision() {
    for (_, _, below, above, _) in ranges() {
        for address in [below, above] {
            let private = matches!(ip(address), IpAddr::V6(v6) if v6.is_unique_local());
            for development in [false, true] {
                assert!(allowed(ip(address), development, false), "{address}");
                assert_eq!(
                    allowed(ip(address), development, true),
                    private,
                    "{address} over http"
                );
            }
        }
    }
}

/// The AWS IPv6 metadata `/32` was accepted over plain HTTP too, like
/// an ordinary private address: it is refused there now as well.
#[test]
fn the_aws_metadata_range_is_refused_over_plain_http_too() {
    for address in [
        "fd00:ec2::",
        "fd00:ec2::1",
        "fd00:ec2::253",
        "fd00:ec2::255",
    ] {
        for development in [false, true] {
            assert!(!allowed(ip(address), development, true), "{address}");
        }
    }
    // An unrelated unique-local address is still a private address.
    assert!(allowed(ip("fd12::1"), false, true));
    assert!(allowed(ip("fd00:ec1::1"), false, true));
}

#[test]
fn loading_an_approval_in_a_listed_range_fails() {
    for (first, last, below, above, _) in ranges() {
        for address in [first, last] {
            for named in [false, true] {
                for scheme in ["https", "http"] {
                    for environment in ["production", "development"] {
                        assert!(
                            ApprovedEndpoints::parse(
                                &approval(scheme, address, named),
                                environment
                            )
                            .is_err(),
                            "{scheme} {address} named={named} {environment}"
                        );
                    }
                }
            }
            // One refused approval refuses the whole configuration.
            let mixed = serde_json::json!([
                {"endpoint": "https://public.example/v1", "addresses": ["8.8.8.8"]},
                {"endpoint": "https://models.internal/v1", "addresses": [address]},
            ])
            .to_string();
            assert!(
                ApprovedEndpoints::parse(&mixed, "production").is_err(),
                "{address}"
            );
        }
        // The neighbours load, over HTTPS.
        for address in [below, above] {
            for named in [false, true] {
                assert!(
                    ApprovedEndpoints::parse(&approval("https", address, named), "production")
                        .is_ok(),
                    "{address}"
                );
            }
        }
    }
}

/// A list of several addresses is refused when any one is in a range.
#[test]
fn one_refused_address_among_several_refuses_the_approval() {
    let value = serde_json::json!([{
        "endpoint": "https://models.internal/v1",
        "addresses": ["8.8.8.8", "10.1.2.3", "198.18.0.1"],
    }])
    .to_string();
    assert!(ApprovedEndpoints::parse(&value, "production").is_err());
    let ordinary = serde_json::json!([{
        "endpoint": "https://models.internal/v1",
        "addresses": ["8.8.8.8", "10.1.2.3"],
    }])
    .to_string();
    assert!(ApprovedEndpoints::parse(&ordinary, "production").is_ok());
}

/// Every encoding of an IPv4 address in an IPv4 range is judged by that
/// address: refused in a listed range, accepted just outside it.
#[test]
fn the_ipv4_ranges_are_refused_through_every_encoding() {
    for (first, last, below, above, _) in ranges().into_iter().take(6) {
        for (address, refused) in [(first, true), (last, true), (below, false), (above, false)] {
            let v4: std::net::Ipv4Addr = address.parse().unwrap();
            let o = v4.octets();
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            let compatible = IpAddr::V6(std::net::Ipv6Addr::new(
                0,
                0,
                0,
                0,
                0,
                0,
                u16::from_be_bytes([o[0], o[1]]),
                u16::from_be_bytes([o[2], o[3]]),
            ));
            let [six_to_four, teredo] = six_to_four_and_teredo(address);
            for form in [IpAddr::V4(v4), mapped, compatible, six_to_four, teredo] {
                for development in [false, true] {
                    assert_eq!(
                        allowed(form, development, false),
                        !refused,
                        "{form} (carrying {address}) development={development}"
                    );
                }
            }
        }
    }
}

/// Egress refuses every listed range for every other client, even under
/// the most permissive policy: the two checks agree.
#[test]
fn egress_refuses_every_listed_range_too() {
    let everything = crate::egress::Policy::new(
        true,
        crate::egress::Networks::parse(crate::egress::PRIVATE_ALLOW_ENV, "0.0.0.0/0,::/0").unwrap(),
    );
    for (first, last, below, above, _) in ranges() {
        for address in [first, last] {
            assert!(!everything.allows(ip(address)), "{address}");
        }
        for address in [below, above] {
            assert!(everything.allows(ip(address)), "{address}");
        }
    }
}

/// The refusal names each affected approval's host, address and
/// category, and nothing else from the URL; other invalidity stays a
/// plain "invalid".
#[test]
fn a_refused_range_is_reported_with_host_address_and_category_only() {
    let value = serde_json::json!([
        {"endpoint": "https://first.example:8443/prefix/v1", "addresses": ["198.18.0.1"]},
        {"endpoint": "https://fine.example/v1", "addresses": ["8.8.8.8"]},
        {"endpoint": "http://[fd00:ec2::1]/v1", "addresses": ["fd00:ec2::1"]},
    ])
    .to_string();
    let Err(Rejected::Refused(refused)) = ApprovedEndpoints::parse_detailed(&value, "production")
    else {
        panic!("expected a refusal naming the approvals");
    };
    let lines: Vec<String> = refused.iter().map(ToString::to_string).collect();
    assert_eq!(
        lines,
        [
            "host first.example pins 198.18.0.1 (category: benchmarking)",
            "host [fd00:ec2::1] pins fd00:ec2::1 (category: AWS metadata range (fd00:ec2::/32))",
        ]
    );
    for line in &lines {
        assert!(!line.contains("8443") && !line.contains("prefix") && !line.contains("://"));
    }
    // Not a range refusal: plain "invalid".
    for value in [
        r#"[{"endpoint":"http://public.example/v1","addresses":["8.8.8.8"]}]"#, // http to public
        r#"[{"endpoint":"https://x.example/v1","addresses":["127.0.0.1"]}]"#, // loopback, production
        r#"[{"endpoint":"https://u:p@x.example/v1","addresses":["198.18.0.1"]}]"#, // credentials
    ] {
        assert!(
            matches!(
                ApprovedEndpoints::parse_detailed(value, "production"),
                Err(Rejected::Invalid)
            ),
            "{value}"
        );
    }
}

/// NAT64 approvals stay refused outright.
#[test]
fn nat64_approvals_stay_refused() {
    for address in ["64:ff9b::808:808", "64:ff9b::a9fe:a9fe", "64:ff9b::c612:1"] {
        for (development, http) in [(false, false), (true, false), (true, true)] {
            assert!(!allowed(ip(address), development, http), "{address}");
        }
        assert!(
            ApprovedEndpoints::parse(&approval("https", address, false), "production").is_err(),
            "{address}"
        );
    }
}

/// Control: an installation with only public and RFC 1918 approvals,
/// loopback in development, and 6to4/Teredo literals carrying such
/// addresses loads exactly as before.
#[test]
fn ordinary_approvals_are_unaffected() {
    let ordinary = r#"[
        {"endpoint":"https://public.example/v1","addresses":["8.8.8.8"]},
        {"endpoint":"http://private.example/v1","addresses":["10.1.2.3"]},
        {"endpoint":"http://private172.example/v1","addresses":["172.16.0.1"]},
        {"endpoint":"http://private192.example/v1","addresses":["192.168.1.1"]},
        {"endpoint":"https://private6.example/v1","addresses":["fd12::1"]},
        {"endpoint":"http://private6http.example/v1","addresses":["fd12::2"]},
        {"endpoint":"https://public6.example/v1","addresses":["2606:4700::1111"]},
        {"endpoint":"https://near.example/v1","addresses":["198.17.255.255","198.20.0.0"]}
    ]"#;
    assert!(ApprovedEndpoints::parse(ordinary, "production").is_ok());
    assert!(
        ApprovedEndpoints::parse(
            r#"[{"endpoint":"http://127.0.0.1:8000/v1","addresses":["127.0.0.1"]}]"#,
            "development"
        )
        .is_ok()
    );
    for embedded in ["8.8.8.8", "10.1.2.3"] {
        for form in six_to_four_and_teredo(embedded) {
            assert!(allowed(form, false, false), "{form}");
            assert!(
                ApprovedEndpoints::parse(
                    &approval("https", &form.to_string(), false),
                    "production"
                )
                .is_ok(),
                "{form}"
            );
        }
    }
}

/// Carrier-grade NAT, link-local, metadata and the rest stay refused.
#[test]
fn previously_refused_approvals_stay_refused() {
    for address in [
        "100.64.0.1",
        "100.100.100.200",
        "169.254.169.254",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "::",
        "fd00:ec2::254",
    ] {
        for (development, http) in [(false, false), (true, false), (true, true)] {
            assert!(!allowed(ip(address), development, http), "{address}");
        }
    }
}

/// A 6to4 or Teredo literal for each IPv4 range, built from the embedded
/// address rather than a hand-computed literal.
fn six_to_four_and_teredo(embedded: &str) -> [IpAddr; 2] {
    let v4: std::net::Ipv4Addr = embedded.parse().unwrap();
    let o = v4.octets();
    let six_to_four = std::net::Ipv6Addr::new(
        0x2002,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
        0,
        0,
        0,
        0,
        1,
    );
    let inverted = !u32::from(v4);
    let teredo = std::net::Ipv6Addr::new(
        0x2001,
        0,
        0,
        0,
        0x8000,
        0x63bf,
        (inverted >> 16) as u16,
        inverted as u16,
    );
    [IpAddr::V6(six_to_four), IpAddr::V6(teredo)]
}

/// #244: only `3fff::/20` is refused. The addresses just outside it
/// (inside the old, over-wide `3ff0::/12` documentation mask) are
/// ordinary global unicast and stay accepted over HTTPS.
#[test]
fn only_3fff_20_is_refused_not_the_wider_3ff0_12() {
    assert!(!allowed(ip("3fff::1"), false, false));
    let strict = crate::egress::Policy::default();
    for address in ["3ff0::1", "3ffe:ffff::1", "3ff1:dead::1", "3fff:1000::1"] {
        assert!(allowed(ip(address), false, false), "{address}");
        assert!(strict.allows(ip(address)), "{address}");
        assert!(
            ApprovedEndpoints::parse(&approval("https", address, false), "production").is_ok(),
            "{address}"
        );
    }
}
