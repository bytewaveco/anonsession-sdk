# AnonSession C++ SDK

**Non-invasive anonymous sessions and progressive account upgrades for C++20 services, game backends, desktop apps, CLIs, and autonomous agents.**

Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and native OpenSSL 3.5+/4.x Post-Quantum FIPS 204 `ML-DSA-44` & `ML-DSA-65` (with pluggable verifier hooks for OpenSSL 3.0–3.4 runtimes).

## Requirements

- C++20 compiler (Clang, GCC, or MSVC)
- CMake 3.20+
- OpenSSL 3.0+ (`OpenSSL::Crypto`; OpenSSL 3.5+ / 4.x enables native FIPS 204 `ML-DSA-44` & `ML-DSA-65`)
- libcurl (`CURL::libcurl`)
- `nlohmann/json` (automatically found via `find_package(nlohmann_json)` or fetched via CMake `FetchContent` at pinned tag `v3.11.3`)

## Installation

### CMake `FetchContent`

```cmake
include(FetchContent)
FetchContent_Declare(
  anonsession
  GIT_REPOSITORY https://github.com/bytewaveco/anonsession-sdk.git
  GIT_TAG sdks/cpp/v0.3.2
  GIT_SHALLOW TRUE
  SOURCE_SUBDIR sdks/cpp
)
FetchContent_MakeAvailable(anonsession)
target_link_libraries(my_app PRIVATE anonsession::anonsession)
```

### Installed package or Conan 2

The SDK is not in the vcpkg or Conan Center registries. To install it, run this from a checkout of this directory:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DANONSESSION_BUILD_TESTS=OFF
cmake --build build
cmake --install build --prefix /path/to/prefix
```

Then add the prefix to `CMAKE_PREFIX_PATH` and use `find_package(anonsession 0.3.2 REQUIRED)`. For Conan 2, run `conan create . --build=missing -s compiler.cppstd=20` instead, which builds against OpenSSL 3. [vcpkg.json](vcpkg.json) lists the dependencies for building with vcpkg.

## Server Quickstart

`base_url` defaults to `https://api.anonsession.com`.

```cpp
#include <anonsession/anonsession.hpp>
#include <cstdlib>
#include <string>

auto env_or_empty = [](const char* name) -> std::string {
  const char* value = std::getenv(name);
  return value ? value : "";
};

anonsession::AnonSessionServer server({
    .project_id = env_or_empty("ANONSESSION_PROJECT_ID"),
    .secret_key = env_or_empty("ANONSESSION_SECRET_KEY"),
    .webhook_secret = env_or_empty("ANONSESSION_WEBHOOK_SECRET"),
});

// 1. Standalone anonymous verification (zero network hops after JWKS cache fill)
anonsession::HttpHeaders headers = {{"Authorization", "Bearer " + jwt}};
if (auto guest = server.verify_headers(headers)) {
  // Stable prn_... owner key for your database rows
  const std::string& owner_id = guest->principal_id;
}

// 2. Unified resolution with your existing auth provider
auto actor = server.resolve(
    headers,
    anonsession::AuthenticatedUserInput{
        .provider = "workos",
        .user_id = user.id,
        .external_id = user.external_id,  // skips /v1/principals/resolve when prefixed with prn_
        .email = user.email,
        .email_verified = user.email_verified,
    });

// 3. Atomic claim inside your post-login callback or signup handler
auto claim = server.claim(
    headers,
    anonsession::ClaimOptions{
        .provider = "workos",
        .user_id = user.id,
        .email = user.email,
        .email_verified = user.email_verified,
        .state = oauth_state,  // or claim_code / deferred_token / omit for embedded flow
    });
if (claim.outcome == anonsession::ClaimOutcomeKind::Merged && claim.merged_from_principal_id) {
  migrate_owner(*claim.merged_from_principal_id, claim.principal_id);
}
```

## Client & Autonomous Agents

```cpp
#include <anonsession/anonsession.hpp>
#include <cstdlib>
#include <iostream>
#include <string>

const char* pk = std::getenv("ANONSESSION_PK");
anonsession::AnonSessionClient client({
    .publishable_key = pk ? pk : "",
});

auto session = client.ensure_session();

// Hand off claiming to a human in a browser tab via PKCE
auto handoff = client.start_handoff();
std::cout << "Claim at https://yourapp.com/claim?code=" << handoff.claim_code << "\n";
if (auto outcome = client.wait_for_handoff(handoff)) {
  std::cout << "Claimed canonical principal: " << outcome->principal_id << "\n";
}
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time `CRYPTO_memcmp` HMAC-SHA256:

```cpp
server.handle_webhook(
    incoming_headers,
    raw_body,
    anonsession::webhook::WebhookHandlers{
        .on_promoted = [](const auto& ev) { /* persist ev.principal_id if desired */ },
        .on_merged = [](const auto& ev) { migrate_owner(ev.merged_from_principal_id, ev.principal_id); },
        .on_expired = [](const auto& ev) { delete_expired_drafts(ev.principal_ids); },
    });
```

## Custom HTTP Transports

Pass any custom `std::shared_ptr<anonsession::HttpTransport>` in `ClientOptions`, `ServerOptions`, or `JwksVerifierOptions` to integrate with your own HTTP stack or run deterministic offline tests. The default `CurlHttpTransport` enforces finite connect/request timeouts (`10s` / `30s`) and keeps libcurl's cookie engine disabled; cookie-transport clients use an isolated per-client `CookieJar`.

## Building & Testing

```sh
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@4
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## License

MIT — see [LICENSE](LICENSE).
