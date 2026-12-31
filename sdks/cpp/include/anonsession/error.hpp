/// @file error.hpp
/// @brief Structured exception type thrown by the AnonSession C++20 SDK.

#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

namespace anonsession {

/// @brief Structured exception thrown by AnonSession HTTP clients, JWKS verification,
/// Proof-of-Work solving, and webhook handlers.
class AnonSessionError : public std::runtime_error {
 public:
  /// @brief Constructs a typed AnonSessionError.
  /// @param status HTTP status code associated with the failure (e.g., 401, 403, 409, 429).
  /// @param code Machine-readable AnonSession error code (e.g., "challenge_required", "token_expired").
  /// @param message Human-readable error description.
  /// @param request_id Optional server request ID from the X-Request-Id header.
  /// @param retry_after Optional retry delay in seconds parsed from the Retry-After header.
  AnonSessionError(
      int status,
      std::string code,
      std::string message,
      std::optional<std::string> request_id = std::nullopt,
      std::optional<std::int64_t> retry_after = std::nullopt);

  /// @brief Returns the HTTP status code associated with this error.
  /// @return HTTP status code.
  [[nodiscard]] int status() const noexcept { return status_; }

  /// @brief Returns the machine-readable AnonSession error code.
  /// @return Error code string.
  [[nodiscard]] const std::string& code() const noexcept { return code_; }

  /// @brief Returns the human-readable error message without the status/code prefix.
  /// @return Human-readable message string.
  [[nodiscard]] const std::string& message() const noexcept { return message_; }

  /// @brief Returns the server request ID from X-Request-Id, if present.
  /// @return Optional request ID string.
  [[nodiscard]] const std::optional<std::string>& request_id() const noexcept {
    return request_id_;
  }

  /// @brief Returns the Retry-After delay in seconds, if present.
  /// @return Optional retry delay in seconds.
  [[nodiscard]] std::optional<std::int64_t> retry_after() const noexcept { return retry_after_; }

 private:
  int status_;
  std::string code_;
  std::string message_;
  std::optional<std::string> request_id_;
  std::optional<std::int64_t> retry_after_;
};

}  // namespace anonsession
