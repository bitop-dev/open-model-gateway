# Open Model Gateway: unreleased

Notes for changes on `main` after [v0.25.0](v0.25.0.md). They become the next release's notes.

- **Active base-image scan exception (#1017):** `.github/trivy-exceptions.yaml` carries owner-approved temporary exceptions (expiring 2026-12-17) for `CVE-2026-107494` and `CVE-2026-124709` in `libssl3t64 3.5.9-1~deb13u1` while `gcr.io/distroless/cc-debian13:nonroot` awaits rebuild with `3.5.10-1~deb13u1`. The gateway uses `rustls`/`aws-lc-rs` and HTTP/1, not OpenSSL or QUIC. Remove this note and clear `.github/trivy-exceptions.yaml` when the base image is re-pinned.
