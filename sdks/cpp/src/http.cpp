#include "anonsession/http.hpp"

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <memory>
#include <mutex>
#include <string>
#include <utility>

#include "anonsession/error.hpp"
#include "anonsession/version.hpp"

namespace anonsession {

namespace {

bool ascii_iequals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) !=
        std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

std::string_view trim_ascii(std::string_view s) noexcept {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

void ensure_curl_global_init() {
  static std::once_flag init_flag;
  std::call_once(init_flag, []() { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

struct CurlDeleter {
  void operator()(CURL* handle) const noexcept {
    if (handle) curl_easy_cleanup(handle);
  }
};

struct CurlSlistDeleter {
  void operator()(curl_slist* list) const noexcept {
    if (list) curl_slist_free_all(list);
  }
};

std::size_t write_body_callback(char* ptr, std::size_t size, std::size_t nmemb, void* userdata) {
  const std::size_t total = size * nmemb;
  auto* out = static_cast<std::string*>(userdata);
  out->append(ptr, total);
  return total;
}

std::size_t write_header_callback(
    char* buffer,
    std::size_t size,
    std::size_t nitems,
    void* userdata) {
  const std::size_t total = size * nitems;
  auto* headers = static_cast<HttpHeaders*>(userdata);
  std::string_view line(buffer, total);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
    line.remove_suffix(1);
  }
  const std::size_t colon = line.find(':');
  if (colon != std::string_view::npos && colon > 0) {
    std::string_view name = trim_ascii(line.substr(0, colon));
    std::string_view value = trim_ascii(line.substr(colon + 1));
    if (!name.empty()) {
      headers->emplace_back(std::string(name), std::string(value));
    }
  }
  return total;
}

std::optional<std::int64_t> parse_retry_after(const HttpHeaders& headers) {
  auto raw = get_header(headers, "retry-after");
  if (!raw.has_value()) return std::nullopt;
  std::string_view trimmed = trim_ascii(*raw);
  std::int64_t value = 0;
  auto [ptr, ec] = std::from_chars(trimmed.data(), trimmed.data() + trimmed.size(), value);
  if (ec == std::errc{} && ptr == trimmed.data() + trimmed.size() && value >= 0) {
    return value;
  }
  return std::nullopt;
}

struct ErrorDetails {
  std::string code;
  std::string message;
};

ErrorDetails read_error_details(const std::string& raw, int status) {
  if (!raw.empty()) {
    auto parsed = JsonValue::parse(raw, nullptr, false);
    if (!parsed.is_discarded() && parsed.is_object()) {
      std::string code;
      std::string message;
      if (auto err_it = parsed.find("error"); err_it != parsed.end() && err_it->is_object()) {
        if (auto c = err_it->find("code"); c != err_it->end() && c->is_string()) {
          code = c->get<std::string>();
        }
        if (auto m = err_it->find("message"); m != err_it->end() && m->is_string()) {
          message = m->get<std::string>();
        }
      }
      if (code.empty()) {
        if (auto c = parsed.find("code"); c != parsed.end() && c->is_string()) {
          code = c->get<std::string>();
        }
      }
      if (message.empty()) {
        if (auto m = parsed.find("message"); m != parsed.end() && m->is_string()) {
          message = m->get<std::string>();
        }
      }
      if (code.empty()) {
        code = "http_" + std::to_string(status);
      }
      if (message.empty()) {
        message = raw;
      }
      return {std::move(code), std::move(message)};
    }
  }

  return {
      "http_" + std::to_string(status),
      raw.empty() ? ("Request failed with status " + std::to_string(status)) : raw,
  };
}

std::string normalize_base_url(std::string base_url) {
  if (base_url.empty()) {
    base_url = std::string(kDefaultBaseUrl);
  }
  while (!base_url.empty() && base_url.back() == '/') {
    base_url.pop_back();
  }
  return base_url;
}

}  // namespace

CurlHttpTransport::CurlHttpTransport(CurlHttpTransportOptions opts)
    : connect_timeout_seconds_(
          opts.connect_timeout_seconds > 0 ? opts.connect_timeout_seconds
                                           : kDefaultConnectTimeoutSeconds),
      timeout_seconds_(
          opts.timeout_seconds > 0 ? opts.timeout_seconds : kDefaultTimeoutSeconds),
      user_agent_(
          opts.user_agent.has_value() && !opts.user_agent->empty()
              ? *opts.user_agent
              : ("anonsession-cpp/" + std::string(kVersion))) {
  ensure_curl_global_init();
}

HttpResponse CurlHttpTransport::send(const HttpRequest& request) {
  std::unique_ptr<CURL, CurlDeleter> curl(curl_easy_init());
  if (!curl) {
    throw AnonSessionError(503, "network_error", "Failed to initialize libcurl easy handle");
  }

  HttpResponse response;
  char error_buf[CURL_ERROR_SIZE] = {};

  curl_easy_setopt(curl.get(), CURLOPT_URL, request.url.c_str());
  curl_easy_setopt(curl.get(), CURLOPT_CONNECTTIMEOUT, connect_timeout_seconds_);
  curl_easy_setopt(curl.get(), CURLOPT_TIMEOUT, timeout_seconds_);
  curl_easy_setopt(curl.get(), CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl.get(), CURLOPT_USERAGENT, user_agent_.c_str());
  curl_easy_setopt(curl.get(), CURLOPT_ERRORBUFFER, error_buf);
  // Explicitly keep libcurl's cookie engine disabled so transports remain stateless.
  curl_easy_setopt(curl.get(), CURLOPT_COOKIEFILE, nullptr);
  curl_easy_setopt(curl.get(), CURLOPT_COOKIEJAR, nullptr);

  if (request.method == "GET") {
    curl_easy_setopt(curl.get(), CURLOPT_HTTPGET, 1L);
  } else if (request.method == "POST") {
    curl_easy_setopt(curl.get(), CURLOPT_POST, 1L);
    curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.body.data());
    curl_easy_setopt(
        curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
  } else {
    curl_easy_setopt(curl.get(), CURLOPT_CUSTOMREQUEST, request.method.c_str());
    if (!request.body.empty()) {
      curl_easy_setopt(curl.get(), CURLOPT_POSTFIELDS, request.body.data());
      curl_easy_setopt(
          curl.get(), CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(request.body.size()));
    }
  }

  std::unique_ptr<curl_slist, CurlSlistDeleter> header_list;
  bool has_expect = false;
  for (const auto& [name, value] : request.headers) {
    if (ascii_iequals(name, "Expect")) {
      has_expect = true;
    }
    std::string line = name + ": " + value;
    curl_slist* next = curl_slist_append(header_list.get(), line.c_str());
    if (!next) {
      throw AnonSessionError(503, "network_error", "Failed to build libcurl header list");
    }
    header_list.release();
    header_list.reset(next);
  }
  if (!has_expect) {
    curl_slist* next = curl_slist_append(header_list.get(), "Expect:");
    if (next) {
      header_list.release();
      header_list.reset(next);
    }
  }
  if (header_list) {
    curl_easy_setopt(curl.get(), CURLOPT_HTTPHEADER, header_list.get());
  }

  curl_easy_setopt(curl.get(), CURLOPT_WRITEFUNCTION, write_body_callback);
  curl_easy_setopt(curl.get(), CURLOPT_WRITEDATA, &response.body);
  curl_easy_setopt(curl.get(), CURLOPT_HEADERFUNCTION, write_header_callback);
  curl_easy_setopt(curl.get(), CURLOPT_HEADERDATA, &response.headers);

  const CURLcode rc = curl_easy_perform(curl.get());
  if (rc != CURLE_OK) {
    const std::string detail =
        error_buf[0] != '\0' ? std::string(error_buf) : std::string(curl_easy_strerror(rc));
    throw AnonSessionError(503, "network_error", "AnonSession HTTP request failed: " + detail);
  }

  long http_code = 0;
  curl_easy_getinfo(curl.get(), CURLINFO_RESPONSE_CODE, &http_code);
  response.status = static_cast<int>(http_code);
  return response;
}

void CookieJar::store_from_headers(const HttpHeaders& response_headers) {
  const SetCookieUpdate update = extract_set_cookie_from_headers(response_headers, "as_refresh");
  if (update.action == SetCookieUpdate::Action::Unchanged) {
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);
  if (update.action == SetCookieUpdate::Action::Delete) {
    cookies_.erase("as_refresh");
  } else if (update.action == SetCookieUpdate::Action::Set && update.value.has_value()) {
    cookies_["as_refresh"] = *update.value;
  }
}

std::optional<std::string> CookieJar::build_cookie_header() const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (cookies_.empty()) {
    return std::nullopt;
  }
  std::string header;
  bool first = true;
  for (const auto& [name, value] : cookies_) {
    if (!first) {
      header.append("; ");
    }
    first = false;
    header.append(name);
    header.push_back('=');
    header.append(value);
  }
  return header;
}

std::optional<std::string> CookieJar::get(std::string_view name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = cookies_.find(std::string(name));
  if (it == cookies_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void CookieJar::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  cookies_.clear();
}

AnonHttpClient::AnonHttpClient(AnonHttpClientOptions opts)
    : base_url_(normalize_base_url(std::move(opts.base_url))),
      api_key_(std::move(opts.api_key)),
      transport_(opts.transport ? std::move(opts.transport)
                                : std::make_shared<CurlHttpTransport>()),
      cookie_jar_(opts.persist_cookies ? std::make_shared<CookieJar>() : nullptr) {}

HttpResponse AnonHttpClient::send_raw(HttpRequest request) const {
  if (cookie_jar_) {
    bool has_cookie_header = false;
    for (const auto& [k, _] : request.headers) {
      if (ascii_iequals(k, "Cookie")) {
        has_cookie_header = true;
        break;
      }
    }
    if (!has_cookie_header) {
      if (auto cookie = cookie_jar_->build_cookie_header(); cookie.has_value()) {
        request.headers.emplace_back("Cookie", *cookie);
      }
    }
  }

  HttpResponse response = transport_->send(request);

  if (cookie_jar_) {
    cookie_jar_->store_from_headers(response.headers);
  }
  return response;
}

JsonHttpResponse AnonHttpClient::request_json(
    std::string_view method,
    std::string_view path,
    const std::optional<JsonValue>& body,
    const HttpHeaders& extra_headers) const {
  HttpRequest req;
  req.method = std::string(method);
  req.url = base_url_ + std::string(path);
  req.headers = extra_headers;
  req.headers.emplace_back("Authorization", "Bearer " + api_key_);
  req.headers.emplace_back("Accept", "application/json");
  if (body.has_value()) {
    req.headers.emplace_back("Content-Type", "application/json");
    req.body = body->dump();
  }

  HttpResponse res = send_raw(std::move(req));
  if (res.status < 200 || res.status >= 300) {
    auto details = read_error_details(res.body, res.status);
    throw AnonSessionError(
        res.status,
        std::move(details.code),
        std::move(details.message),
        get_header(res.headers, "x-request-id"),
        parse_retry_after(res.headers));
  }

  JsonValue parsed = JsonValue(nullptr);
  if (!res.body.empty()) {
    parsed = JsonValue::parse(res.body, nullptr, false);
    if (parsed.is_discarded()) {
      throw AnonSessionError(
          502,
          "invalid_response",
          "Failed to parse JSON response",
          get_header(res.headers, "x-request-id"));
    }
  }

  SetCookieUpdate refresh_cookie = extract_set_cookie_from_headers(res.headers, "as_refresh");
  return {std::move(parsed), std::move(res.headers), std::move(refresh_cookie)};
}

HttpHeaders AnonHttpClient::request_empty(
    std::string_view method,
    std::string_view path,
    const std::optional<JsonValue>& body,
    const HttpHeaders& extra_headers) const {
  HttpRequest req;
  req.method = std::string(method);
  req.url = base_url_ + std::string(path);
  req.headers = extra_headers;
  req.headers.emplace_back("Authorization", "Bearer " + api_key_);
  if (body.has_value()) {
    req.headers.emplace_back("Content-Type", "application/json");
    req.body = body->dump();
  }

  HttpResponse res = send_raw(std::move(req));
  if (res.status < 200 || res.status >= 300) {
    auto details = read_error_details(res.body, res.status);
    throw AnonSessionError(
        res.status,
        std::move(details.code),
        std::move(details.message),
        get_header(res.headers, "x-request-id"),
        parse_retry_after(res.headers));
  }

  return res.headers;
}

void AnonHttpClient::clear_cookies() const {
  if (cookie_jar_) {
    cookie_jar_->clear();
  }
}

std::optional<std::string> get_header(const HttpHeaders& headers, std::string_view name) {
  for (const auto& [k, v] : headers) {
    if (ascii_iequals(k, name)) {
      return v;
    }
  }
  return std::nullopt;
}

std::vector<std::string> get_all_headers(const HttpHeaders& headers, std::string_view name) {
  std::vector<std::string> result;
  for (const auto& [k, v] : headers) {
    if (ascii_iequals(k, name)) {
      result.push_back(v);
    }
  }
  return result;
}

std::optional<std::string> extract_cookie_from_headers(
    const HttpHeaders& headers,
    std::string_view name) {
  if (name.empty()) {
    name = "as_refresh";
  }
  const std::string prefix = std::string(name) + "=";
  for (const auto& [k, raw] : headers) {
    if (!ascii_iequals(k, "Cookie")) {
      continue;
    }
    std::string_view view(raw);
    while (!view.empty()) {
      const std::size_t semi = view.find(';');
      std::string_view part =
          trim_ascii(semi == std::string_view::npos ? view : view.substr(0, semi));
      if (semi == std::string_view::npos) {
        view = {};
      } else {
        view.remove_prefix(semi + 1);
      }

      if (part.starts_with(prefix)) {
        return std::string(part.substr(prefix.size()));
      }
    }
  }
  return std::nullopt;
}

SetCookieUpdate extract_set_cookie_from_headers(
    const HttpHeaders& headers,
    std::string_view name) {
  if (name.empty()) {
    name = "as_refresh";
  }

  SetCookieUpdate result;
  for (const auto& [header_name, value] : headers) {
    if (!ascii_iequals(header_name, "Set-Cookie")) {
      continue;
    }

    std::string_view raw(value);
    const std::size_t semi = raw.find(';');
    std::string_view pair = trim_ascii(semi == std::string_view::npos ? raw : raw.substr(0, semi));
    const std::size_t eq = pair.find('=');
    if (eq == std::string_view::npos || eq == 0) {
      continue;
    }

    std::string_view cookie_name = trim_ascii(pair.substr(0, eq));
    if (cookie_name != name) {
      continue;
    }

    std::string_view cookie_val = trim_ascii(pair.substr(eq + 1));
    bool expired = cookie_val.empty();
    if (!expired && semi != std::string_view::npos) {
      std::string_view attrs = raw.substr(semi + 1);
      while (!attrs.empty()) {
        const std::size_t next_semi = attrs.find(';');
        std::string_view attr = trim_ascii(
            next_semi == std::string_view::npos ? attrs : attrs.substr(0, next_semi));
        if (next_semi == std::string_view::npos) {
          attrs = {};
        } else {
          attrs.remove_prefix(next_semi + 1);
        }

        const std::size_t attr_eq = attr.find('=');
        if (attr_eq == std::string_view::npos) {
          continue;
        }
        std::string_view attr_key = trim_ascii(attr.substr(0, attr_eq));
        std::string_view attr_val = trim_ascii(attr.substr(attr_eq + 1));

        if (ascii_iequals(attr_key, "Max-Age")) {
          std::int64_t max_age = 0;
          auto [ptr, ec] =
              std::from_chars(attr_val.data(), attr_val.data() + attr_val.size(), max_age);
          if (ec == std::errc{} && ptr == attr_val.data() + attr_val.size() && max_age <= 0) {
            expired = true;
          }
        } else if (ascii_iequals(attr_key, "Expires")) {
          if (attr_val.find("1970") != std::string_view::npos) {
            expired = true;
          }
        }
      }
    }

    if (expired) {
      result.action = SetCookieUpdate::Action::Delete;
      result.value.reset();
    } else {
      result.action = SetCookieUpdate::Action::Set;
      result.value = std::string(cookie_val);
    }
  }

  return result;
}

std::optional<std::string> extract_bearer_from_headers(const HttpHeaders& headers) {
  auto auth = get_header(headers, "Authorization");
  if (!auth.has_value()) {
    return std::nullopt;
  }
  std::string_view trimmed = trim_ascii(*auth);
  if (trimmed.size() <= 7) {
    return std::nullopt;
  }
  if (!ascii_iequals(trimmed.substr(0, 6), "bearer")) {
    return std::nullopt;
  }
  std::string_view rest = trimmed.substr(6);
  if (rest.empty() || !std::isspace(static_cast<unsigned char>(rest.front()))) {
    return std::nullopt;
  }
  std::string_view token = trim_ascii(rest);
  if (token.empty()) {
    return std::nullopt;
  }
  return std::string(token);
}

}  // namespace anonsession
