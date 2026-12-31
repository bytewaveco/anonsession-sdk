# AnonSession SDK Monorepo

This repository houses the official AnonSession SDKs under `sdks/`:

- `sdks/typescript/` — TypeScript / JavaScript SDK (`anonsession` on npm)
- `sdks/python/` — Python SDK (`anonsession` on PyPI)
- `sdks/rust/` — Rust SDK (`anonsession` on crates.io)
- `sdks/go/` — Go SDK (`github.com/bytewaveco/anonsession-sdk/sdks/go` on pkg.go.dev)
- `sdks/ruby/` — Ruby SDK (`anonsession` on RubyGems)
- `sdks/java/` — Java SDK (`com.anonsession:anonsession` on Maven Central)
- `sdks/kotlin/` — Kotlin SDK (`com.anonsession:anonsession-kotlin` on Maven Central)
- `sdks/dotnet/` — C# / .NET SDK (`AnonSession` on NuGet)
- `sdks/php/` — PHP SDK (`anonsession/anonsession` on Packagist)
- `sdks/swift/` — Swift SDK (`AnonSession` via Swift Package Manager)
- `sdks/elixir/` — Elixir SDK (`anonsession` on Hex.pm)
- `sdks/dart/` — Dart / Flutter SDK (`anonsession` on pub.dev)
- `sdks/cpp/` — C++20 SDK (`anonsession::anonsession` via CMake / vcpkg / Conan)

Keep protocol behavior, JWT/JWKS policy (`ES256`, `RS256`, `ML-DSA-44`, `ML-DSA-65`), webhook signing verification, PoW solving, and claim flows consistent across all SDKs. Keep project secrets (`sk_...`) and webhook signing secrets (`whsec_...`) on the server. Never point integration tests at a hosted service. Keep all public APIs documented with idiomatic doc comments in every language.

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

## Go SDK (`sdks/go/`)

Keep the module path `github.com/bytewaveco/anonsession-sdk/sdks/go` with GoDoc comments on all exported items and pure-Go FIPS 204 ML-DSA (`github.com/cloudflare/circl`).

Run in `sdks/go/`:
`test -z "$(gofmt -l .)"`, `go vet ./...`, and `go test -race -v ./...`.

## Ruby SDK (`sdks/ruby/`)

Keep the gem name `anonsession` with zero runtime gem dependencies and YARD documentation on public APIs.

Run in `sdks/ruby/`:
`bundle exec rubocop`, `bundle exec rake test`, and `gem build anonsession.gemspec`.

## Java SDK (`sdks/java/`)

Keep Maven coordinates `com.anonsession:anonsession` targeting Java 17+ with strict `-Xdoclint:all` Javadoc and pure-Java ML-DSA via Bouncy Castle.

Run in `sdks/java/`:
`mvn -B test javadoc:javadoc package`.

## Kotlin SDK (`sdks/kotlin/`)

Keep Maven coordinates `com.anonsession:anonsession-kotlin` targeting JVM 17+ with `suspend` coroutines, KDoc + Dokka generation, and pure-JVM ML-DSA via Bouncy Castle.

Run in `sdks/kotlin/`:
`gradle --no-daemon check dokkaGenerate`.

## C# / .NET SDK (`sdks/dotnet/`)

Keep the NuGet package ID `AnonSession` (`net8.0+`), `<GenerateDocumentationFile>true</GenerateDocumentationFile>`, and `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`.

Run in `sdks/dotnet/`:
`dotnet test --configuration Release` and `dotnet pack src/AnonSession/AnonSession.csproj --configuration Release --no-build`.

## PHP SDK (`sdks/php/`)

Keep Composer package `anonsession/anonsession` (`>=8.2`, `declare(strict_types=1);`, zero Composer runtime dependencies) with PHPDoc generics passing PHPStan level 8.

Run in `sdks/php/`:
`vendor/bin/phpstan analyse`, `vendor/bin/php-cs-fixer fix --dry-run --diff`, and `vendor/bin/phpunit`.

## Swift SDK (`sdks/swift/`)

Keep the SwiftPM product `AnonSession` compatible with Apple platforms and Linux under Swift 6 strict concurrency (`-strict-concurrency=complete`) with DocC comments on public symbols.

Run in `sdks/swift/`:
`swift test -Xswiftc -strict-concurrency=complete`.

## Elixir SDK (`sdks/elixir/`)

Keep Hex package `anonsession` (`Elixir ~> 1.15`) with `@moduledoc`, `@doc`, and `@spec` on all public modules and functions.

Run in `sdks/elixir/`:
`mix format --check-formatted`, `mix compile --warnings-as-errors`, `mix docs`, and `mix test`.

## Dart / Flutter SDK (`sdks/dart/`)

Keep pub.dev package `anonsession` pure-Dart (zero `dart:io` imports in library code) with `public_member_api_docs` enforced.

Run in `sdks/dart/`:
`dart format --output=none --set-exit-if-changed .`, `dart analyze --fatal-infos`, and `dart test`.

## C++20 SDK (`sdks/cpp/`)

Keep CMake target `anonsession::anonsession` (C++20, `-Wall -Wextra -Wpedantic`, OpenSSL 3.0–4.x including native OpenSSL 3.5+/4.x ML-DSA) with Doxygen comments on public headers.

Run in `sdks/cpp/`:
`cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build --parallel && ctest --test-dir build --output-on-failure`.
