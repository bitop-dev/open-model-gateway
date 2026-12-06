//! Pure policy layer selection and limit composition.
use super::Limits;

/// Rate limits and same-period budgets take the minimum. Budgets of different
/// periods are all enforced independently.
pub(crate) fn compose(a: &Limits, b: &Limits) -> Limits {
    fn min(a: Option<i64>, b: Option<i64>) -> Option<i64> {
        match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
    let mut budgets = a.budgets.clone();
    for (p, amount) in &b.budgets {
        budgets
            .entry(*p)
            .and_modify(|v| *v = (*v).min(*amount))
            .or_insert(*amount);
    }
    Limits {
        requests_per_minute: min(a.requests_per_minute, b.requests_per_minute),
        tokens_per_minute: min(a.tokens_per_minute, b.tokens_per_minute),
        concurrent_requests: min(a.concurrent_requests, b.concurrent_requests),
        concurrent_jobs: min(a.concurrent_jobs, b.concurrent_jobs),
        storage_bytes: min(a.storage_bytes, b.storage_bytes),
        key_issuances_per_holder: min(a.key_issuances_per_holder, b.key_issuances_per_holder),
        key_issuances_per_workspace: min(
            a.key_issuances_per_workspace,
            b.key_issuances_per_workspace,
        ),
        budgets,
    }
}

/// Select the live platform layer and retain the original values for editing.
/// Missing override issuance caps inherit the type's caps for rows predating
/// migration 0053. Other missing override fields leave that platform cap unset.
pub(crate) fn platform_layers(
    type_default: &Limits,
    override_layer: Option<Limits>,
) -> (Limits, Limits) {
    let own = override_layer.unwrap_or_else(|| Limits {
        key_issuances_per_holder: None,
        key_issuances_per_workspace: None,
        ..type_default.clone()
    });
    let mut platform = own.clone();
    platform.key_issuances_per_holder = platform
        .key_issuances_per_holder
        .or(type_default.key_issuances_per_holder);
    platform.key_issuances_per_workspace = platform
        .key_issuances_per_workspace
        .or(type_default.key_issuances_per_workspace);
    (platform, own)
}
