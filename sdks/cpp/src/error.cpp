#include "anonsession/error.hpp"

#include <string>
#include <utility>

namespace anonsession {

namespace {

std::string format_error_message(int status, const std::string& code, const std::string& message) {
  return "AnonSessionError(" + std::to_string(status) + " " + code + "): " + message;
}

}  // namespace

AnonSessionError::AnonSessionError(
    int status,
    std::string code,
    std::string message,
    std::optional<std::string> request_id,
    std::optional<std::int64_t> retry_after)
    : std::runtime_error(format_error_message(status, code, message)),
      status_(status),
      code_(std::move(code)),
      message_(std::move(message)),
      request_id_(std::move(request_id)),
      retry_after_(retry_after) {}

}  // namespace anonsession
