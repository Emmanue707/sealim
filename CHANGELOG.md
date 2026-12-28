# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-28

### Fixed

- **Core** — Trust file parsing uses owned strings so JSON escapes in issuer names decode correctly; key validity checks reject `issued_at` values that do not fit in `i64`.
- **Registry** — Rate limiter evicts idle buckets and caps map size; trusted-proxy client IP prefers `X-Real-IP` and the rightmost `X-Forwarded-For` hop; `SEALIM_TRUSTED_PROXY` parses common false/true strings.
- **Web verifier** — Dark-mode skip link contrast; registry fetch validates URL scheme and times out after 10 seconds.

## [0.1.1] - 2026-12-15

### Added

- **CLI** — `verify --json` structured output, `sealim batch` for sealing many documents, trust import/list/remove subcommands, and shell completions (bash, fish, zsh).
- **Registry** — document list and stats endpoints, `/version`, request logging, configurable write rate limit, schema migrations table and `expires_at` on documents, CORS allows `POST`, and `VERSION` build argument in the Dockerfile.
- **Tests** — core edge cases, verify key validity window tests, QR text edge cases, seal roundtrip property test, fuzz targets for verify and trust parsing, and registry HTTP API integration tests.

### Changed

- Public registry hostname is now [sealim-registry.waghitech.com](https://sealim-registry.waghitech.com) (README and hosted web verifier).
- Registry SQLite driver: `modernc.org/sqlite` 1.64.
- Go toolchain for the registry: 1.26.12.
- `ed25519-dalek` 3.0 and `age` 0.13 in the CLI (security advisories; existing encrypted key files still decrypt).

## [0.1.0] - 2026-11-21

First public release of Sealim.

### Added

- **Rust core and CLI (`sealim-cli`)** — issue Ed25519-signed QR payloads (`SL1:`), verify offline against trust files, optional registry lookups, and encrypted issuer key handling. Payload layout is defined in [SPEC.md](SPEC.md).
- **Go registry** — small HTTP service for document status (`valid`, `revoked`, `superseded`) keyed by `doc_id`.
- **WASM browser verifier** — static `web/` page and `sealim-wasm` crate for in-browser verification without installing the CLI.
- **Demo fixtures** — University of Waghi example under `examples/university-of-waghi/`.
- **Test vectors** — JSON fixtures under `crates/sealim-core/tests/vectors/`.

### Notes

This release is early work in progress. It has not been independently audited and is **not** suitable for production credentials or high-assurance use. Treat keys, trust files, and registry data as experimental.

Project site and hosted verifier: [https://sealim.waghitech.com](https://sealim.waghitech.com).

[0.1.2]: https://github.com/Emmanue707/sealim/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/Emmanue707/sealim/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Emmanue707/sealim/releases/tag/v0.1.0