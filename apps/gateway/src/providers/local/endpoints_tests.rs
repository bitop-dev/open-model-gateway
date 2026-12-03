use super::*;
#[test]
fn canonical_exact_approval_and_dangerous_destinations() {
    for endpoint in [
        "http://user:secret@host/v1",
        "http://host/v1?x=1",
        "http://host/v1#x",
        "file:///v1",
        "http://host/../v1",
        "http://HOST/v1",
        "http://host/v1%2f",
    ] {
        assert!(canonical(endpoint).is_err(), "{endpoint}");
    }
    for address in [
        "169.254.169.254",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "fe80::1",
        "ff02::1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "100.100.100.200",
        "fd00:ec2::254",
    ] {
        assert!(!allowed(address.parse().unwrap(), true, false), "{address}");
    }
    assert!(!allowed("127.0.0.1".parse().unwrap(), false, true));
    assert!(allowed("127.0.0.1".parse().unwrap(), true, true));
    let p = ApprovedEndpoints::parse(
        r#"[{"endpoint":"http://local.example:8000/v1","addresses":["10.10.1.20"]}]"#,
        "production",
    )
    .unwrap();
    assert!(p.approved("http://local.example:8000/v1/").is_ok());
    assert!(p.approved("http://other.example:8000/v1").is_err());
    assert!(
        ApprovedEndpoints::parse(
            r#"[{"endpoint":"http://127.0.0.1:8000/v1","addresses":["10.10.1.20"]}]"#,
            "development"
        )
        .is_err()
    );
}
/// Independent approval oracle based on the implementation at a99bb00.
/// It decodes embedded IPv4 addresses with `oracle_translated_v4` and
/// recurses into itself, keeping the expected decisions independent of the
/// current classifier.
fn before(ip: IpAddr, development: bool, http: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let o = ip.octets();
            if ip.is_unspecified()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_broadcast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && (64..=127).contains(&o[1]))
            {
                return false;
            }
            if ip.is_loopback() {
                return development;
            }
            !http || ip.is_private()
        }
        IpAddr::V6(ip) => {
            if ip.is_loopback() {
                return development;
            }
            if let Some(v4) = ip.to_ipv4() {
                return before(IpAddr::V4(v4), development, http);
            }
            if ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_multicast()
                || ip == "fd00:ec2::254".parse::<std::net::Ipv6Addr>().unwrap()
            {
                return false;
            }
            let global = !http && (ip.segments()[0] & 0xe000) == 0x2000;
            // 6to4 (2002::/16) and Teredo (2001::/32) are inside 2000::/3 but
            // carry an IPv4 destination: judge it as a plain IPv4 address, so
            // metadata, link-local and loopback (outside development) cannot
            // hide behind them (#196). NAT64 is not in 2000::/3 and stays refused.
            if global
                && let Some(v4) = oracle_translated_v4(ip)
                && !before(IpAddr::V4(v4), development, http)
            {
                return false;
            }
            ip.is_unique_local() || global
        }
    }
}
/// The IPv4 destination an IPv6 address embeds (NAT64, 6to4 or Teredo),
/// decoded independently of `egress::translated_v4` for [`before`]'s
/// sake: this oracle must not call into any current production helper.
fn oracle_translated_v4(ip: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let s = ip.segments();
    let low = (u32::from(s[6]) << 16) | u32::from(s[7]);
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return Some(std::net::Ipv4Addr::from(low));
    }
    if s[0] == 0x2002 {
        return Some(std::net::Ipv4Addr::from(
            (u32::from(s[1]) << 16) | u32::from(s[2]),
        ));
    }
    (s[0] == 0x2001 && s[1] == 0).then(|| std::net::Ipv4Addr::from(!low))
}

/// The ranges #203 release N+1 refuses for approvals (the issue's list),
/// written as CIDR masks from the issue text, independently of
/// `special_use.rs`'s octet checks and of `allowed`: a drift in either is
/// caught by comparing against this.
fn oracle_in_v4(ip: std::net::Ipv4Addr, base: [u8; 4], prefix: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    u32::from(ip) & mask == u32::from(std::net::Ipv4Addr::from(base)) & mask
}
fn oracle_in_v6(ip: std::net::Ipv6Addr, base: [u16; 8], prefix: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - prefix).unwrap_or(0);
    u128::from(ip) & mask == u128::from(std::net::Ipv6Addr::from(base)) & mask
}
fn oracle_refused_range_v4(ip: std::net::Ipv4Addr) -> bool {
    [
        ([198, 18, 0, 0], 15),   // benchmarking
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 88, 99, 0], 24),  // deprecated 6to4 relays
        ([192, 0, 2, 0], 24),    // documentation
        ([198, 51, 100, 0], 24), // documentation
        ([203, 0, 113, 0], 24),  // documentation
    ]
    .iter()
    .any(|(base, prefix)| oracle_in_v4(ip, *base, *prefix))
}
/// Whether an approval address is in one of the ranges #203 refuses,
/// after decoding any IPv4 address it carries (mapped, compatible, 6to4
/// or Teredo, per the RFCs). NAT64 is refused outright elsewhere and
/// loopback is never in these ranges.
fn oracle_refused_range(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => oracle_refused_range_v4(ip),
        IpAddr::V6(ip) => {
            let s = ip.segments();
            let low = std::net::Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7]));
            if s[..6] == [0; 6] || (s[..5] == [0; 5] && s[5] == 0xffff) {
                return oracle_refused_range_v4(low);
            }
            if (s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0))
                && oracle_translated_v4(ip).is_some_and(oracle_refused_range_v4)
            {
                return true;
            }
            [
                ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),  // documentation
                ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),      // documentation (RFC 9637)
                ([0x2001, 2, 0, 0, 0, 0, 0, 0], 48),      // benchmarking
                ([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0], 32), // AWS metadata range
            ]
            .iter()
            .any(|(base, prefix)| oracle_in_v6(ip, *base, *prefix))
        }
    }
}

/// 6to4 and Teredo carry an IPv4 destination; over HTTPS they are judged by
/// it (#196): metadata and loopback (outside development) are refused,
/// private and public addresses are accepted as they are when written
/// plainly. Nothing else changes.
#[test]
fn six_to_four_and_teredo_are_judged_by_their_embedded_address() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    // Metadata, link-local and other refused IPv4 destinations.
    for address in [
        "2002:a9fe:a9fe::1",                    // 6to4 of 169.254.169.254
        "2001:0:4136:e378:8000:63bf:5601:5601", // Teredo of 169.254.169.254
        "2002:6464:64c8::1",                    // 6to4 of 100.100.100.200 (CGNAT)
        "2002:0000:0001::1",                    // 6to4 of 0.0.0.1
        "2002:e000:1::1",                       // 6to4 of 224.0.0.1
    ] {
        for development in [false, true] {
            assert!(!allowed(ip(address), development, false), "{address}");
        }
    }
    // Loopback only in development, as a plain 127.0.0.1.
    assert!(!allowed(ip("2002:7f00:1::1"), false, false));
    assert!(allowed(ip("2002:7f00:1::1"), true, false));
    // Private and public destinations over HTTPS, like their plain forms.
    assert!(allowed(ip("2002:0a00:1::1"), false, false), "private");
    assert!(
        allowed(ip("2002:0808:0808::1"), false, false),
        "public 6to4"
    );
    assert!(
        allowed(ip("2001:0:4136:e378:8000:63bf:f7f7:f7f7"), false, false),
        "public Teredo"
    );
    // Plain HTTP to these forms stays refused, as before.
    for address in ["2002:0808:0808::1", "2002:0a00:1::1", "2002:7f00:1::1"] {
        assert!(!allowed(ip(address), true, true), "{address}");
    }
    // NAT64 stays refused, public destination or not.
    for address in ["64:ff9b::808:808", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1"] {
        for (development, http) in [(false, false), (true, false), (true, true)] {
            assert!(!allowed(ip(address), development, http), "{address}");
        }
    }
}

/// #203 release N+1: the special-use ranges v0.6.0 through v0.8.0 still
/// accepted over HTTPS (v0.8.0 warned) are refused, in every environment.
/// The exhaustive per-range boundary tests are in `refused_range_tests`.
#[test]
fn special_use_ranges_approved_before_are_now_refused() {
    for address in [
        "198.18.0.1",
        "192.0.0.1",
        "192.88.99.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "2001:db8::1",
        "3fff::1",
        "2001:2::1",
        "fd00:ec2::1",
    ] {
        for development in [false, true] {
            assert!(
                !allowed(address.parse().unwrap(), development, false),
                "{address}"
            );
        }
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4096))]
    /// Against the behaviour before #196: nothing is newly allowed, and
    /// the only newly refused addresses are 6to4 and Teredo addresses
    /// whose embedded IPv4 the plain rules refuse (#196), or an address
    /// in one of the special-use ranges #203 refuses (release N+1).
    #[test]
    fn approvals_differ_from_before_only_by_the_embedded_address(
        bits in proptest::prelude::any::<u32>(),
        filler in proptest::prelude::any::<[u16; 8]>(),
        form in 0usize..6,
        development in proptest::prelude::any::<bool>(),
        http in proptest::prelude::any::<bool>(),
    ) {
        let (hi, lo) = ((bits >> 16) as u16, bits as u16);
        let (nhi, nlo) = ((!bits >> 16) as u16, !bits as u16);
        let f = filler;
        let (ip, embedded): (IpAddr, Option<std::net::Ipv4Addr>) = match form {
            0 => (std::net::Ipv4Addr::from(bits).into(), None),
            1 => (std::net::Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, hi, lo]).into(), None),
            2 => (std::net::Ipv6Addr::from([0x64, 0xff9b, 0, 0, 0, 0, hi, lo]).into(), None),
            3 => (
                std::net::Ipv6Addr::from([0x2002, hi, lo, f[3], f[4], f[5], f[6], f[7]]).into(),
                Some(std::net::Ipv4Addr::from(bits)),
            ),
            4 => (
                std::net::Ipv6Addr::from([0x2001, 0, f[2], f[3], f[4], f[5], nhi, nlo]).into(),
                Some(std::net::Ipv4Addr::from(bits)),
            ),
            _ => (std::net::Ipv6Addr::from(f).into(), None),
        };
        let (now, was) = (allowed(ip, development, http), before(ip, development, http));
        proptest::prop_assert!(!now || was, "newly allowed: {}", ip);
        if was && !now {
            let by_embedded = embedded
                .is_some_and(|inner| !http && !before(IpAddr::V4(inner), development, false));
            proptest::prop_assert!(by_embedded || oracle_refused_range(ip), "{}", ip);
        }
        // Nothing else moved for a form with no embedded address to judge,
        // outside the refused ranges.
        if embedded.is_none() && !oracle_refused_range(ip) {
            proptest::prop_assert_eq!(now, was, "{}", ip);
        }
    }
}

/// First and last address of every IPv4 range in #203's special-use
/// table (`special_use.rs`), as the `u32` bit pattern: biases the
/// proptest below toward exactly these boundaries instead of only
/// sampling them by chance.
fn v4_range_boundaries() -> Vec<u32> {
    let a = |o0: u8, o1: u8, o2: u8, o3: u8| u32::from(std::net::Ipv4Addr::new(o0, o1, o2, o3));
    vec![
        a(0, 0, 0, 0),
        a(0, 255, 255, 255), // "this network" (Reserved)
        a(10, 0, 0, 0),
        a(10, 255, 255, 255), // RFC 1918 (Private)
        a(100, 64, 0, 0),
        a(100, 127, 255, 255), // CGNAT (Cgnat)
        a(100, 100, 100, 200), // Alibaba metadata (Metadata)
        a(127, 0, 0, 0),
        a(127, 255, 255, 255), // loopback (Loopback)
        a(169, 254, 0, 0),
        a(169, 254, 255, 255), // link-local, cloud metadata (LinkLocal)
        a(172, 16, 0, 0),
        a(172, 31, 255, 255), // RFC 1918 (Private)
        a(192, 0, 0, 0),
        a(192, 0, 0, 255), // IETF protocol assignments
        a(192, 0, 2, 0),
        a(192, 0, 2, 255), // documentation
        a(192, 88, 99, 0),
        a(192, 88, 99, 255), // deprecated 6to4 relay
        a(192, 168, 0, 0),
        a(192, 168, 255, 255), // RFC 1918 (Private)
        a(198, 18, 0, 0),
        a(198, 19, 255, 255), // benchmarking
        a(198, 51, 100, 0),
        a(198, 51, 100, 255), // documentation
        a(203, 0, 113, 0),
        a(203, 0, 113, 255), // documentation
        a(191, 255, 255, 255),
        a(192, 0, 1, 0),
        a(192, 0, 1, 255),
        a(192, 0, 3, 0), // just outside the IETF and documentation /24s
        a(192, 88, 98, 255),
        a(192, 88, 100, 0), // just outside the deprecated 6to4 relay /24
        a(198, 17, 255, 255),
        a(198, 20, 0, 0), // just outside benchmarking
        a(198, 51, 99, 255),
        a(198, 51, 101, 0),
        a(203, 0, 112, 255),
        a(203, 0, 114, 0), // just outside the documentation /24s
        a(224, 0, 0, 0),
        a(239, 255, 255, 255), // multicast (Multicast)
        a(240, 0, 0, 0),
        a(255, 255, 255, 254), // reserved
        a(255, 255, 255, 255), // broadcast
    ]
}
/// First and last address (segments) of every IPv6-only range in
/// #203's special-use table.
fn v6_range_boundaries() -> Vec<[u16; 8]> {
    vec![
        [0, 0, 0, 0, 0, 0, 0, 0],      // unspecified (Reserved)
        [0, 0, 0, 0, 0, 0, 0, 1],      // ::1 (Loopback)
        [0xfe80, 0, 0, 0, 0, 0, 0, 0], // link-local start
        [
            0xfebf, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // link-local end
        [0xfec0, 0, 0, 0, 0, 0, 0, 0], // deprecated site-local start (Reserved)
        [
            0xfeff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // site-local end
        [0xfc00, 0, 0, 0, 0, 0, 0, 0], // unique-local start (Private)
        [
            0xfdff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // unique-local end
        [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0], // AWS metadata range start
        [
            0xfd00, 0x0ec2, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // AWS metadata range end
        [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], // exact AWS metadata address
        [0xff00, 0, 0, 0, 0, 0, 0, 0], // multicast start
        [
            0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // multicast end
        [0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], // documentation start
        [
            0x2001, 0xdb8, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // documentation end
        [0x3fff, 0, 0, 0, 0, 0, 0, 0], // 3fff::/20 start (documentation)
        [
            0x3fff, 0x0fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // 3fff::/20 end
        [0x3ff0, 0, 0, 0, 0, 0, 0, 0], // just outside the issue's /20 (legacy 3ff0::/12 start)
        [
            0x3ffe, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // just below 3fff::
        [0x2001, 2, 0, 0, 0, 0, 0, 0], // benchmarking start
        [0x2001, 2, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff], // benchmarking end
        [
            0x2001, 0xdb7, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // just below documentation
        [0x2001, 0xdb9, 0, 0, 0, 0, 0, 0], // just above documentation
        [0x3fff, 0x1000, 0, 0, 0, 0, 0, 0], // just above 3fff::/20
        [0x2001, 1, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff], // just below benchmarking
        [0x2001, 2, 1, 0, 0, 0, 0, 0], // just above benchmarking
        [
            0xfd00, 0x0ec1, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // just below AWS range
        [0xfd00, 0x0ec3, 0, 0, 0, 0, 0, 0], // just above AWS range
        [0x2000, 0, 0, 0, 0, 0, 0, 0], // public (2000::/3) start
        [
            0x3fff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
        ], // 2000::/3 end
    ]
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8192))]
    /// Approval agrees with the frozen oracle except for the special-use
    /// ranges checked independently by `oracle_refused_range`. The generated
    /// cases exercise both development settings, every listed address encoding,
    /// and the boundaries of the special-use ranges.
    #[test]
    fn allowed_matches_the_frozen_a99bb00_oracle_exactly(
        random_bits in proptest::prelude::any::<u32>(),
        v4_boundary_pick in 0usize..v4_range_boundaries().len(),
        use_v4_boundary in proptest::prelude::any::<bool>(),
        random_segments in proptest::prelude::any::<[u16; 8]>(),
        v6_boundary_pick in 0usize..v6_range_boundaries().len(),
        use_v6_boundary in proptest::prelude::any::<bool>(),
        filler in proptest::prelude::any::<[u16; 8]>(),
        form in 0usize..7,
        development in proptest::prelude::any::<bool>(),
        http in proptest::prelude::any::<bool>(),
    ) {
        let v4_boundaries = v4_range_boundaries();
        let v6_boundaries = v6_range_boundaries();
        let bits = if use_v4_boundary { v4_boundaries[v4_boundary_pick] } else { random_bits };
        let (hi, lo) = ((bits >> 16) as u16, bits as u16);
        let (nhi, nlo) = ((!bits >> 16) as u16, !bits as u16);
        let f = filler;
        let ip: IpAddr = match form {
            0 => std::net::Ipv4Addr::from(bits).into(),
            1 => std::net::Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, hi, lo]).into(), // mapped
            2 => std::net::Ipv6Addr::from([0, 0, 0, 0, 0, 0, hi, lo]).into(), // deprecated compatible
            3 => std::net::Ipv6Addr::from([0x2002, hi, lo, f[3], f[4], f[5], f[6], f[7]]).into(), // 6to4
            4 => std::net::Ipv6Addr::from([0x2001, 0, f[2], f[3], f[4], f[5], nhi, nlo]).into(), // Teredo
            5 => std::net::Ipv6Addr::from([0x64, 0xff9b, 0, 0, 0, 0, hi, lo]).into(), // NAT64
            _ => {
                let s = if use_v6_boundary { v6_boundaries[v6_boundary_pick] } else { random_segments };
                std::net::Ipv6Addr::from(s).into()
            }
        };
        proptest::prop_assert_eq!(
            allowed(ip, development, http),
            before(ip, development, http) && !oracle_refused_range(ip),
            "{} development={} http={}", ip, development, http
        );
    }
}

#[test]
fn metrics_urls_must_be_an_approved_origin() {
    let p = ApprovedEndpoints::parse(
        r#"[{"endpoint":"http://gpu.example:8000/v1","addresses":["10.10.1.20"]},{"endpoint":"https://proxy.example/vllm/v1","addresses":["10.10.1.21"]}]"#,
        "production",
    )
    .unwrap();
    assert_eq!(
        p.metrics_endpoint("http://gpu.example:8000/metrics")
            .unwrap()
            .1,
        "http://gpu.example:8000/metrics"
    );
    assert!(
        p.metrics_endpoint("https://proxy.example/vllm/metrics")
            .is_ok()
    );
    for url in [
        "http://gpu.example:9000/metrics",
        "http://other.example:8000/metrics",
        "http://gpu.example:8000/v1/metrics",
        "http://gpu.example:8000/metrics?x=1",
        "http://gpu.example:8000/metrics#x",
        "http://u:p@gpu.example:8000/metrics",
        "http://gpu.example:8000/stats",
        "https://gpu.example:8000/metrics",
        "https://proxy.example/metrics",
        "http://GPU.example:8000/metrics",
    ] {
        assert!(p.metrics_endpoint(url).is_err(), "{url}");
    }
}
