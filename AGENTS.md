# AnonSession SDK Monorepo

This repository houses the official AnonSession SDKs under `sdks/`:

- `sdks/typescript/` — TypeScript / JavaScript SDK (`anonsession` on npm)
- `sdks/python/` — Python SDK (`anonsession` on PyPI)
- `sdks/rust/` — Rust SDK (`anonsession` on crates.io)

Keep protocol behavior, JWT/JWKS policy (`ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`), webhook signing verification, PoW solving, and claim flows consistent across all SDKs. Keep project secrets (`sk_...`) and webhook signing secrets (`whsec_...`) on the server. Never point integration tests at a hosted service.

## TypeScript SDK (`sdks/typescript/`)

Keep the package name `anonsession` and the root, `/client`, and `/server` entry points compatible. Keep runtime dependencies at zero. Document public APIs with JSDoc and update README examples when usage changes.

Use Bun for dependencies and Node.js 24.7+ for tests. Check that `globalThis.localStorage?.setItem` is a function before using browser storage.

Run in `sdks/typescript/`:
`bun install --frozen-lockfile`, `bun run check`, `bun run test`, `bun run prove`, and `npm pack --dry-run` before shipping. When a local server checkout is available, set `ANONSESSION_ROOT` and run `bun run test:e2e`.

## Python SDK (`sdks/python/`)

Keep the package name `anonsession` with PEP 561 typing (`py.typed`), both synchronous and asynchronous clients/servers, and docstrings on public APIs.

Run in `sdks/python/`:
`ruff check src tests`, `ruff format --check src tests`, `mypy src`, `pytest`, and `python -m build` before shipping.

## Rust SDK (`sdks/rust/`)

Keep the crate name `anonsession` with rustdoc comments on public items and pure-Rust cryptography (no system OpenSSL build dependency).

Run in `sdks/rust/`:
`cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo test`, and `cargo package --list` before shipping.
