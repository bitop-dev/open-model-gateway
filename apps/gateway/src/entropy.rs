//! Secret randomness: inference key secrets, sign-in/session/CSRF tokens,
//! invitation tokens, file-store data keys and nonces.
//!
//! Every secret comes from the operating system's CSPRNG (`rand::rngs::SysRng`,
//! getrandom). Since rand 0.10 that source is fallible, and so is this module:
//! a failure is an error the caller must return (management `503`, sign-in
//! `500`, file store `unavailable`, CLI non-zero exit). It never panics and
//! never falls back to another generator: `rand::rng()`/`ThreadRng` is also a
//! CSPRNG but panics when the OS source fails, and seeded generators
//! (`StdRng`) are deterministic. The gateway's own rand dependency does not
//! enable `thread_rng`, but tungstenite 0.30 (upstream realtime transport)
//! enables rand's default features, so `ThreadRng` is compiled in
//! transitively and used by tungstenite only for WebSocket masking and
//! handshake keys; no gateway secret is drawn from it. `StdRng` is used only
//! by routing for its seeded, non-secret weighted choice.
//!
//! Two guards keep secrets here. The source scan in this module's tests
//! refuses generators by name (`rand`, `OsRng`, `RandomState`, `HasherRng`,
//! `/dev/urandom`, SQL `gen_random_bytes`, ...) outside this file. Library
//! calls that draw randomness without such a name (tungstenite's
//! `generate_key` and `IntoClientRequest`, `aead::Generate`, oauth2's
//! `CsrfToken::new_random*` and `PkceCodeChallenge::new_random*` (re-exported
//! by openidconnect), openidconnect's `Nonce::new_random*`, rustls's
//! `SecureRandom::fill`, key exchange and ticketers, tower's `HasherRng`,
//! `RandomState::new`) are `disallowed-methods` in `clippy.toml`, resolved by
//! path (#511). OAuth state, the OIDC nonce and the PKCE verifier are drawn
//! here and passed to the `new` constructors (`identity/login.rs`). The one
//! sanctioned call is the upstream realtime handshake request
//! (`providers/openai/realtime.rs` `handshake_request`), whose
//! `Sec-WebSocket-Key` is a protocol nonce, not a secret.
//!
//! UUIDs are identifiers, never secrets: `Uuid::new_v4()`, `Uuid::now_v7()`
//! and `Uuid::new_v7()` (with any `ContextV7`), and SQL `gen_random_uuid()`,
//! are allowed for row ids, the public id half of a key token, lease and
//! claim fencing tokens compared in SQL, multipart boundaries and event ids.
//! A value that must be unguessable to protect anything (a credential, a
//! token that authorizes on its own, a key or a nonce) is drawn here, never
//! from a UUID. The UUID binding check reads gateway production Rust modules and
//! literal SQL there, plus SQL files under gateway src, migrations,
//! enterprise_migrations and deploy/staging. tools/loadgen, crates/* and
//! apps/gateway/tests are outside its inventory.
//!
//! This syntax check follows expression tails (including if/match arms and
//! closure bodies), call arguments, method receivers, unwrap_or arguments,
//! casts, `?` and `.await`. It checks free static/const initializers, plain
//! local assignments, and identifier bindings in let, let-else and if-let.
//! Tuple and slice patterns are checked position by position when the
//! initializer is a tuple or array literal. Destructuring a tuple or array
//! returned by an `if` or `match` requires review. Other patterns (such as
//! `Some(token)` or the captured rest slice itself), associated constants,
//! earlier bindings, early returns and other method arguments require review.
//! The check does not expand Rust macros
//! (including tokio::select! and format!). Review formatted credentials for
//! a separately generated secret alongside any public UUID, as in auth.rs
//! and admin_tokens.rs.
//!
//! SQL checks recognize gen_random_uuid() with explicit target columns or
//! AS aliases. Implicit SELECT aliases, tuple SET, uuid_generate_v4(),
//! uuidv7(), and data flow through a CTE or function require review.
//! Names match by substring with an exact key_id exemption and scoped fence
//! exceptions. UUID identifiers named api_key_id, token_id or idempotency_key
//! can therefore be reported even when public.
//!
//! The scan reads source text. A path assembled at run time is not seen:
//! `Path::join`, `format!`, slices joined with `join("/")`, text read with
//! `include_str!`, and crate-local macros wrapping `concat!`.
use std::fmt;

use rand::{TryRng, rngs::SysRng};

/// The operating system's random number generator failed. No secret was
/// produced; the operation must fail closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntropyUnavailable;

impl fmt::Display for EntropyUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the operating system random number generator is unavailable")
    }
}
impl std::error::Error for EntropyUnavailable {}

/// Fill `dest` from the OS CSPRNG, or fail closed (`dest` must then be
/// discarded).
pub fn fill(dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
    fill_quiet(dest).map_err(|_| failed())
}

fn fill_quiet(dest: &mut [u8]) -> Result<(), EntropyUnavailable> {
    #[cfg(any(test, feature = "integration-tests"))]
    if seam::failing() {
        return Err(EntropyUnavailable);
    }
    SysRng.try_fill_bytes(dest).map_err(|_| EntropyUnavailable)
}

/// Non-secret optional telemetry identity: fail without logging or a fallback.
/// Secret generation must keep using `fill`/`bytes` and its diagnostics.
pub(crate) fn bytes_quiet<const N: usize>() -> Result<[u8; N], EntropyUnavailable> {
    let mut out = [0u8; N];
    fill_quiet(&mut out)?;
    Ok(out)
}

/// `N` bytes from the OS CSPRNG.
pub fn bytes<const N: usize>() -> Result<[u8; N], EntropyUnavailable> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// 32 random bytes, hex-encoded (64 characters).
pub fn hex_token() -> Result<String, EntropyUnavailable> {
    Ok(hex::encode(bytes::<32>()?))
}

fn failed() -> EntropyUnavailable {
    // No secret material exists to log; the error itself is the signal.
    tracing::error!(
        "operating system random number generator failed; refusing to generate a secret"
    );
    EntropyUnavailable
}

/// Test seam: make [`fill`] fail on the current thread while the guard lives
/// (tests run handlers on a current-thread runtime, so the failure stays
/// local to the test that asked for it).
#[cfg(any(test, feature = "integration-tests"))]
pub mod seam {
    use std::cell::Cell;

    thread_local! {
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn failing() -> bool {
        FAIL.with(Cell::get)
    }
    /// Until dropped, every [`super::fill`] on this thread fails.
    pub struct FailGuard(());
    impl Drop for FailGuard {
        fn drop(&mut self) {
            FAIL.with(|f| f.set(false));
        }
    }
    pub fn fail_on_this_thread() -> FailGuard {
        FAIL.with(|f| f.set(true));
        FailGuard(())
    }
}

#[cfg(test)]
mod tests;
