/// @file http.hpp
/// @brief Pluggable HTTP transport, stateless libcurl transport, isolated cookie jar, and HTTP client helpers.

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "anonsession/types.hpp"

namespace anonsession {

/// @brief Default hosted AnonSession API base URL (`"https://api.anonsession.com"`).
inline constexpr std::string_view kDefaultBaseUrl = "https://api.anonsession.com";

/// @brief Default TCP connect timeout in seconds applied to `CurlHttpTransport`.
inline constexpr long kDefaultConnectTimeoutSeconds = 10;

/// @brief Default total request timeout in seconds applied to `CurlHttpTransport`.
inline constexpr long kDefaultTimeoutSeconds = 30;

/// @brief Ordered list of HTTP header name/value pairs preserving duplicate headers (e.g., `Set-Cookie`).
using HttpHeaders = std::vector<std::pair<std::string, std::string>>;

/// @brief Outgoing HTTP request sent via `HttpTransport`.
struct HttpRequest {
  /// @brief HTTP method (e.g., `"GET"`, `"POST"`, `"PATCH"`).
  std::string method;
  /// @brief Absolute request URL.
  std::string url;
  /// @brief Request headers.
  HttpHeaders headers;
  /// @brief Raw request body bytes (empty when no body is sent).
  std::string body;
};

/// @brief Incoming HTTP response returned by `HttpTransport`.
struct HttpResponse {
  /// @brief HTTP status code (e.g., `200`, `401`, `403`, `429`).
  int status = 0;
  /// @brief Response headers.
  HttpHeaders headers;
  /// @brief Raw response body bytes.
  std::string body;
};

/// @brief Abstract synchronous HTTP transport interface enabling custom clients and deterministic testing.
class HttpTransport {
 public:
  /// @brief Virtual destructor.
  virtual ~HttpTransport() = default;

  /// @brief Sends an HTTP request and returns the raw HTTP response.
  /// @param request Outgoing HTTP request.
  /// @return Raw HTTP response containing status code, headers, and body.
  /// @throws AnonSessionError On network, DNS, TLS, or timeout failures.
  [[nodiscard]] virtual HttpResponse send(const HttpRequest& request) = 0;
};

/// @brief Configuration options for `CurlHttpTransport`.
struct CurlHttpTransportOptions {
  /// @brief TCP connect timeout in seconds (default: 10).
  long connect_timeout_seconds = kDefaultConnectTimeoutSeconds;
  /// @brief Total request timeout in seconds (default: 30).
  long timeout_seconds = kDefaultTimeoutSeconds;
  /// @brief Optional custom User-Agent string (defaults to `"anonsession-cpp/<version>"`).
  std::optional<std::string> user_agent;
};

/// @brief Stateless, thread-safe libcurl HTTP transport with finite timeouts and no global cookie engine.
///
/// Never enables `CURLOPT_COOKIEFILE` or `CURLOPT_COOKIEJAR` so shared server and bearer transports
/// cannot leak cookies across requests or visitors.
class CurlHttpTransport final : public HttpTransport {
 public:
  /// @brief Constructs a stateless libcurl transport with finite timeouts.
  /// @param opts Optional timeout and User-Agent configuration.
  explicit CurlHttpTransport(CurlHttpTransportOptions opts = {});

  /// @brief Sends an HTTP request via libcurl using a fresh per-call handle.
  /// @param request Outgoing HTTP request.
  /// @return Raw HTTP response containing status code, headers, and body.
  /// @throws AnonSessionError With status 503 (`network_error`) on libcurl transport failure.
  [[nodiscard]] HttpResponse send(const HttpRequest& request) override;

 private:
  long connect_timeout_seconds_;
  long timeout_seconds_;
  std::string user_agent_;
};

/// @brief Thread-safe, isolated per-client HTTP cookie jar used exclusively by cookie-transport clients.
///
/// Parses `Set-Cookie` response headers and emits `Cookie` request headers (including `as_refresh`).
class CookieJar {
 public:
  /// @brief Updates stored cookies from all `Set-Cookie` headers in a response.
  /// @param response_headers Response headers returned by the server.
  void store_from_headers(const HttpHeaders& response_headers);

  /// @brief Formats the current cookies into a single `Cookie` header value (e.g., `"as_refresh=..."`).
  /// @return Formatted `Cookie` header value, or std::nullopt if the jar is empty.
  [[nodiscard]] std::optional<std::string> build_cookie_header() const;

  /// @brief Looks up a single cookie value by name.
  /// @param name Cookie name (e.g., `"as_refresh"`).
  /// @return Cookie value if present, otherwise std::nullopt.
  [[nodiscard]] std::optional<std::string> get(std::string_view name) const;

  /// @brief Removes all cookies from the jar.
  void clear();

 private:
  mutable std::mutex mutex_;
  std::map<std::string, std::string> cookies_;
};

/// @brief Parsed JSON API response paired with raw HTTP response headers.
struct JsonHttpResponse {
  /// @brief Parsed JSON payload (null JSON if the response body was empty).
  JsonValue data;
  /// @brief Raw HTTP response headers.
  HttpHeaders headers;
};

/// @brief Configuration options for `AnonHttpClient`.
struct AnonHttpClientOptions {
  /// @brief AnonSession API base URL (default: `"https://api.anonsession.com"`).
  std::string base_url = std::string(kDefaultBaseUrl);
  /// @brief Publishable (`pk_...`) or secret (`sk_...`) API key sent via `Authorization: Bearer`.
  std::string api_key;
  /// @brief Optional custom HTTP transport (defaults to stateless `CurlHttpTransport`).
  std::shared_ptr<HttpTransport> transport;
  /// @brief When `true`, attaches a private per-client `CookieJar` for cookie-transport clients.
  /// Must remain `false` for servers and bearer-transport clients.
  bool persist_cookies = false;
};

/// @brief Authenticated JSON HTTP client used internally by `AnonSessionClient` and `AnonSessionServer`.
class AnonHttpClient {
 public:
  /// @brief Constructs an authenticated AnonSession HTTP client.
  /// @param opts Connection, API key, transport, and cookie-isolation options.
  explicit AnonHttpClient(AnonHttpClientOptions opts);

  /// @brief Returns the normalized base URL without trailing slashes.
  /// @return Base URL string.
  [[nodiscard]] const std::string& base_url() const noexcept { return base_url_; }

  /// @brief Returns the underlying `HttpTransport`.
  /// @return Shared pointer to the configured transport.
  [[nodiscard]] std::shared_ptr<HttpTransport> transport() const noexcept { return transport_; }

  /// @brief Sends an authenticated JSON request to `base_url + path` and parses the JSON response.
  /// @param method HTTP method (e.g., `"GET"`, `"POST"`, `"PATCH"`).
  /// @param path Relative API path starting with `'/'` (e.g., `"/v1/sessions"`).
  /// @param body Optional JSON request payload.
  /// @param extra_headers Optional additional HTTP headers.
  /// @return Parsed JSON response paired with response headers.
  /// @throws AnonSessionError On network failures, non-2xx HTTP statuses, or invalid JSON responses.
  [[nodiscard]] JsonHttpResponse request_json(
      std::string_view method,
      std::string_view path,
      const std::optional<JsonValue>& body = std::nullopt,
      const HttpHeaders& extra_headers = {}) const;

  /// @brief Sends an authenticated HTTP request that ignores any response body on 2xx success.
  /// @param method HTTP method.
  /// @param path Relative API path starting with `'/'`.
  /// @param body Optional JSON request payload.
  /// @param extra_headers Optional additional HTTP headers.
  /// @return Response headers returned by the server.
  /// @throws AnonSessionError On network failures or non-2xx HTTP statuses.
  [[nodiscard]] HttpHeaders request_empty(
      std::string_view method,
      std::string_view path,
      const std::optional<JsonValue>& body = std::nullopt,
      const HttpHeaders& extra_headers = {}) const;

  /// @brief Sends a raw request to an arbitrary absolute URL (e.g., a host-backend `mint_endpoint`),
  /// applying this client's isolated `CookieJar` when `persist_cookies` is enabled without adding the API key.
  /// @param request Outgoing HTTP request.
  /// @return Raw HTTP response.
  /// @throws AnonSessionError On transport failures.
  [[nodiscard]] HttpResponse send_raw(HttpRequest request) const;

  /// @brief Clears any cookies held in this client's isolated `CookieJar` (no-op if stateless).
  void clear_cookies() const;

 private:
  std::string base_url_;
  std::string api_key_;
  std::shared_ptr<HttpTransport> transport_;
  std::shared_ptr<CookieJar> cookie_jar_;
};

/// @brief Performs an ASCII case-insensitive lookup for the first matching header value.
/// @param headers HTTP header list to search.
/// @param name Header name to match case-insensitively.
/// @return First matching header value, or std::nullopt if absent.
[[nodiscard]] std::optional<std::string> get_header(
    const HttpHeaders& headers,
    std::string_view name);

/// @brief Performs an ASCII case-insensitive lookup for all matching header values.
/// @param headers HTTP header list to search.
/// @param name Header name to match case-insensitively.
/// @return Vector of all matching header values in order.
[[nodiscard]] std::vector<std::string> get_all_headers(
    const HttpHeaders& headers,
    std::string_view name);

/// @brief Extracts a named cookie value from incoming HTTP `Cookie` headers.
/// @param headers Incoming HTTP request headers.
/// @param name Cookie name to extract (defaults to `"as_refresh"`).
/// @return Cookie value if present, or std::nullopt when absent.
[[nodiscard]] std::optional<std::string> extract_cookie_from_headers(
    const HttpHeaders& headers,
    std::string_view name = "as_refresh");

/// @brief Extracts a Bearer token from the `Authorization` header of incoming HTTP headers.
/// @param headers Incoming HTTP request headers.
/// @return Trimmed Bearer token string, or std::nullopt when missing or not a Bearer scheme.
[[nodiscard]] std::optional<std::string> extract_bearer_from_headers(const HttpHeaders& headers);

}  // namespace anonsession
