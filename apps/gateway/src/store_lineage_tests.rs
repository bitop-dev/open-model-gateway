use super::*;
#[test]
fn scheduled_report_lineage_compares_embedded_versions_not_contiguous_numbers() {
    let expected: &[(i64, &[u8])] = &[(57, b"previous"), (61, b"reports")];
    let mut applied = vec![(57, b"previous".to_vec(), true)];
    assert!(lineage_matches(&applied, expected, false));
    assert!(!lineage_matches(&applied, expected, true));
    applied.push((61, b"reports".to_vec(), true));
    assert!(lineage_matches(&applied, expected, true));
    applied.insert(1, (58, b"not embedded".to_vec(), true));
    assert!(!lineage_matches(&applied, expected, false));
}
#[test]
fn upgrades_accept_only_a_recognized_nonempty_successful_prefix() {
    let expected: &[(i64, &[u8])] = &[(1, b"first"), (2, b"second")];
    let prefix = vec![(1, b"first".to_vec(), true)];
    assert!(lineage_matches(&prefix, expected, false));
    assert!(!lineage_matches(&prefix, expected, true));
    let full = vec![(1, b"first".to_vec(), true), (2, b"second".to_vec(), true)];
    assert!(lineage_matches(&full, expected, false));
    assert!(lineage_matches(&full, expected, true));
    for bad in [
        vec![],
        vec![(2, b"second".to_vec(), true)],
        vec![(1, b"changed".to_vec(), true)],
        vec![(1, b"first".to_vec(), false)],
        vec![
            (1, b"first".to_vec(), true),
            (2, b"second".to_vec(), true),
            (3, b"future".to_vec(), true),
        ],
    ] {
        assert!(!lineage_matches(&bad, expected, false));
        assert!(!lineage_matches(&bad, expected, true));
    }
}

#[test]
fn store_is_single_arc_pointer() {
    assert_eq!(std::mem::size_of::<Store>(), std::mem::size_of::<usize>());
}
