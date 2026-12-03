//! Text limits shared by the management API, sign-in, SCIM and bootstrap.

/// Text limits count characters (Unicode scalar values), as the OpenAPI
/// contract's `maxLength` and the web forms do, never UTF-8 bytes (#405).
/// O(`max`): it never walks past the limit.
pub(crate) fn chars_at_most(s: &str, max: usize) -> bool {
    s.chars().nth(max).is_none()
}

/// Email shape shared by sign-in, SCIM, directory management and bootstrap:
/// at most 320 characters, one `@` with non-empty local and domain parts,
/// and no whitespace or control characters.
pub(crate) fn email_valid(s: &str) -> bool {
    chars_at_most(s, 320)
        && s.split('@').count() == 2
        && s.split('@').all(|part| !part.is_empty())
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}
