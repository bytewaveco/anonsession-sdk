/// @file webhook.hpp
/// @brief Constant-time HMAC-SHA256 webhook signature verification and typed event dispatch.

#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "anonsession/http.hpp"
#include "anonsession/types.hpp"

namespace anonsession::webhook {

/// @brief Default webhook timestamp replay window tolerance in seconds (`300`).
inline constexpr std::int64_t kDefaultWebhookToleranceSec = 300;

/// @brief Parameters passed to `verify_webhook_signature`.
struct VerifyWebhookSignatureOptions {
  /// @brief Project webhook signing secret (`whsec_...`).
  std::string secret;
  /// @brief Raw value of the incoming `X-AnonSession-Signature` HTTP header (`t=<unix>,v1=<hex>`).
  std::string header;
  /// @brief Exact raw request body bytes received over the wire before JSON parsing.
  std::string raw_body;
  /// @brief Maximum allowed timestamp drift in seconds (default: 300).
  std::int64_t tolerance_sec = kDefaultWebhookToleranceSec;
  /// @brief Optional Unix timestamp override in seconds (primarily for deterministic tests).
  std::optional<std::int64_t> now_sec;
};

/// @brief Configuration options passed to `verify_webhook_request` and `handle_webhook`.
struct VerifyWebhookRequestOptions {
  /// @brief Project webhook signing secret (`whsec_...`).
  std::string secret;
  /// @brief Maximum allowed timestamp drift in seconds (default: 300).
  std::int64_t tolerance_sec = kDefaultWebhookToleranceSec;
  /// @brief Optional Unix timestamp override in seconds (primarily for deterministic tests).
  std::optional<std::int64_t> now_sec;
};

/// @brief Typed event callbacks dispatched by `handle_webhook`.
struct WebhookHandlers {
  /// @brief Invoked when a new account adopts a guest principal (`principal.promoted`).
  std::function<void(const PrincipalPromotedWebhookEvent&)> on_promoted;
  /// @brief Invoked when a guest principal merges into an existing account (`principal.merged`).
  std::function<void(const PrincipalMergedWebhookEvent&)> on_merged;
  /// @brief Invoked when unclaimed anonymous principals expire (`principal.expired`).
  std::function<void(const PrincipalExpiredWebhookEvent&)> on_expired;
  /// @brief Catch-all callback invoked for every verified webhook event after any specific handler.
  std::function<void(const WebhookEvent&)> on_event;
};

/// @brief Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header using OpenSSL HMAC-SHA256
/// and `CRYPTO_memcmp` constant-time digest comparison with replay-window enforcement.
/// @param opts Signing secret, signature header, raw request body, and optional tolerance/clock overrides.
/// @return `true` if the timestamp is within tolerance and the HMAC-SHA256 signature matches.
[[nodiscard]] bool verify_webhook_signature(const VerifyWebhookSignatureOptions& opts);

/// @brief Verifies an incoming webhook request's signature, headers, and JSON body, returning a typed `WebhookEvent`.
/// @param headers Incoming HTTP headers (`X-AnonSession-Signature`, `X-AnonSession-Event`, `X-AnonSession-Delivery`).
/// @param raw_body Exact raw request body bytes received over the wire.
/// @param opts Webhook signing secret and optional replay tolerance/clock overrides.
/// @return Verified and parsed `WebhookEvent`.
/// @throws AnonSessionError With status 401 (`invalid_webhook_signature`) on invalid signature,
/// or status 400 (`invalid_webhook_payload` / `unknown_webhook_event`) on malformed or unknown events.
[[nodiscard]] WebhookEvent verify_webhook_request(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const VerifyWebhookRequestOptions& opts);

/// @brief Verifies an incoming webhook request and dispatches it to any configured typed handlers.
/// @param headers Incoming HTTP headers.
/// @param raw_body Exact raw request body bytes.
/// @param opts Webhook signing secret and optional replay tolerance/clock overrides.
/// @param handlers Optional event callbacks (`on_promoted`, `on_merged`, `on_expired`, `on_event`).
/// @return Verified `WebhookEvent` after all matching handlers complete.
/// @throws AnonSessionError When signature verification fails or the event payload is malformed.
WebhookEvent handle_webhook(
    const HttpHeaders& headers,
    std::string_view raw_body,
    const VerifyWebhookRequestOptions& opts,
    const WebhookHandlers& handlers);

}  // namespace anonsession::webhook
