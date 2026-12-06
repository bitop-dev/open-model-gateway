use super::BudgetPeriod;
use crate::{
    management::governance::{Limits, compose, platform_layers, validate_tighten},
    proptest_support_tests::config,
};
use proptest::prelude::*;

const CAP_COUNT: usize = 7 + BudgetPeriod::ALL.len();
type Caps = [Option<i64>; CAP_COUNT];

fn limits(caps: Caps) -> Limits {
    let [
        rpm,
        tpm,
        requests,
        jobs,
        bytes,
        issuances_holder,
        issuances_workspace,
        budgets @ ..,
    ] = caps;
    Limits {
        requests_per_minute: rpm,
        tokens_per_minute: tpm,
        concurrent_requests: requests,
        concurrent_jobs: jobs,
        storage_bytes: bytes,
        key_issuances_per_holder: issuances_holder,
        key_issuances_per_workspace: issuances_workspace,
        budgets: BudgetPeriod::ALL
            .into_iter()
            .zip(budgets)
            .filter_map(|(period, amount)| amount.map(|amount| (period, amount)))
            .collect(),
    }
}

fn optional_caps() -> impl Strategy<Value = Caps> {
    let cap = prop_oneof![
        7 => 1_i64..=10_000,
        1 => Just(0),
        1 => Just(i64::MAX - 1),
        1 => Just(i64::MAX),
    ];
    prop::array::uniform(prop::option::of(cap))
}

fn minimum<const N: usize>(layers: [Caps; N]) -> Caps {
    std::array::from_fn(|index| layers.iter().filter_map(|layer| layer[index]).min())
}

proptest! {
    #![proptest_config(config(512))]

    #[test]
    fn effective_limits_are_the_minimum_of_active_layers(
        default in optional_caps(),
        override_layer in prop::option::of(optional_caps()),
        local in optional_caps(),
        key in optional_caps(),
    ) {
        let mut expected_platform = override_layer.unwrap_or(default);
        for issuance in [5, 6] {
            expected_platform[issuance] = expected_platform[issuance].or(default[issuance]);
        }
        let (platform, _) = platform_layers(&limits(default), override_layer.map(limits));
        // Storage and issuance caps are workspace-only.
        let mut key = key;
        key[4..7].fill(None);
        let effective = compose(&compose(&platform, &limits(local)), &limits(key));
        prop_assert_eq!(effective, limits(minimum([expected_platform, local, key])));
    }

    #[test]
    fn absent_children_inherit_each_cap(
        platform in optional_caps(),
        child in optional_caps(),
    ) {
        let platform = limits(platform);
        let child = limits(child);
        let empty = Limits::default();
        prop_assert!(validate_tighten(&empty, &[&platform], &empty).is_ok());
        prop_assert_eq!(compose(&platform, &empty), platform.clone());
        prop_assert_eq!(
            compose(&compose(&platform, &child), &empty),
            compose(&platform, &child),
        );
    }

    #[test]
    fn every_scalar_and_budget_period_is_tighten_only(
        tight in 1_i64..9_999,
        gap in 1_i64..=10_000,
    ) {
        let loose = (tight + gap).min(10_000);
        let empty = Limits::default();
        for index in 0..CAP_COUNT {
            let mut caps = [None; CAP_COUNT];
            caps[index] = Some(tight);
            let lower = limits(caps);
            caps[index] = Some(loose);
            let upper = limits(caps);
            for parents in [[&upper, &lower], [&lower, &upper]] {
                prop_assert!(validate_tighten(&lower, &parents, &empty).is_ok(), "{index}");
                prop_assert!(validate_tighten(&upper, &parents, &empty).is_err(), "{index}");
            }
            prop_assert!(validate_tighten(&lower, &[&upper], &upper).is_ok(), "{index}");
            prop_assert!(validate_tighten(&lower, &[&lower], &lower).is_ok(), "{index}");
            prop_assert!(validate_tighten(&upper, &[], &lower).is_err(), "{index}");
            prop_assert!(validate_tighten(&empty, &[], &lower).is_err(), "{index}");
        }
    }

    #[test]
    fn clearing_an_override_restores_the_type_and_keeps_local_tightenings(
        default in optional_caps(),
        override_layer in optional_caps(),
        candidate in optional_caps(),
    ) {
        let local = std::array::from_fn(|index| {
            candidate[index].map(|amount| default[index].map_or(amount, |cap| cap.min(amount)))
        });
        let type_layer = limits(default);
        let local_layer = limits(local);
        prop_assert!(validate_tighten(&local_layer, &[&type_layer], &Limits::default()).is_ok());

        let (overridden, _) = platform_layers(&type_layer, Some(limits(override_layer)));
        let (restored, _) = platform_layers(&type_layer, None);
        prop_assert_eq!(&restored, &type_layer);
        prop_assert_eq!(compose(&restored, &local_layer), limits(minimum([default, local])));
        prop_assert_eq!(
            compose(&overridden, &local_layer),
            limits(minimum([
                std::array::from_fn(|index| {
                    if [5, 6].contains(&index) {
                        override_layer[index].or(default[index])
                    } else {
                        override_layer[index]
                    }
                }),
                local,
            ])),
        );
    }
}
