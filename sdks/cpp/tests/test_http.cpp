#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::test;

TEST_CASE(header_and_cookie_extraction) {
  HttpHeaders headers = {
      {"Authorization", "  bearer   eyJ.test.token  "},
      {"Cookie", "other=1; as_refresh=asr_abc123; theme=dark"},
      {"X-Request-Id", "req_999"},
  };

  auto bearer = extract_bearer_from_headers(headers);
  REQUIRE(bearer.has_value());
  REQUIRE_EQ(*bearer, "eyJ.test.token");

  auto refresh = extract_cookie_from_headers(headers);
  REQUIRE(refresh.has_value());
  REQUIRE_EQ(*refresh, "asr_abc123");

  auto theme = extract_cookie_from_headers(headers, "theme");
  REQUIRE(theme.has_value());
  REQUIRE_EQ(*theme, "dark");

  REQUIRE(!extract_cookie_from_headers(headers, "missing").has_value());
  REQUIRE(!extract_bearer_from_headers({{"Authorization", "Basic abc"}}).has_value());
}

TEST_CASE(cookie_jar_persistence_and_expiration) {
  CookieJar jar;
  jar.store_from_headers({
      {"Set-Cookie", "app_session=secret_app; Path=/; HttpOnly"},
      {"Set-Cookie", "csrf=tok_csrf; Path=/"},
      {"Set-Cookie", "as_refresh=asr_v1; Path=/; HttpOnly; Secure; SameSite=Lax"},
      {"Set-Cookie", "aux=hello; Path=/"},
  });

  REQUIRE_EQ(*jar.get("as_refresh"), "asr_v1");
  REQUIRE(!jar.get("app_session").has_value());
  REQUIRE(!jar.get("csrf").has_value());
  REQUIRE(!jar.get("aux").has_value());
  auto hdr = jar.build_cookie_header();
  REQUIRE(hdr.has_value());
  REQUIRE_EQ(*hdr, "as_refresh=asr_v1");

  // Max-Age=0 deletes as_refresh
  jar.store_from_headers({{"Set-Cookie", "as_refresh=gone; Max-Age=0; Path=/"}});
  REQUIRE(!jar.get("as_refresh").has_value());
  REQUIRE(!jar.build_cookie_header().has_value());

  // Expires=1970 deletes as_refresh
  jar.store_from_headers({{"Set-Cookie", "as_refresh=asr_v2; Path=/"}});
  REQUIRE_EQ(*jar.get("as_refresh"), "asr_v2");
  jar.store_from_headers(
      {{"Set-Cookie", "as_refresh=old; Expires=Thu, 01 Jan 1970 00:00:00 GMT"}});
  REQUIRE(!jar.get("as_refresh").has_value());
  REQUIRE(!jar.build_cookie_header().has_value());

  // extract_set_cookie_from_headers ignores unrelated cookies
  auto ignored = extract_set_cookie_from_headers(
      {{"Set-Cookie", "app_session=xyz; Path=/"}, {"Set-Cookie", "csrf=abc"}});
  REQUIRE(ignored.action == SetCookieUpdate::Action::Unchanged);
  REQUIRE(!ignored.value.has_value());
}

TEST_CASE(stateless_vs_isolated_cookie_clients) {
  int call = 0;
  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest&) -> HttpResponse {
    ++call;
    return HttpResponse{
        .status = 200,
        .headers = {{"Set-Cookie", "as_refresh=asr_cookie_" + std::to_string(call) + "; HttpOnly"}},
        .body = R"({"ok":true})",
    };
  });

  // Stateless client must NEVER persist or replay cookies
  AnonHttpClient stateless({
      .base_url = "https://api.example.com/",
      .api_key = "sk_test",
      .transport = transport,
      .persist_cookies = false,
  });
  REQUIRE_EQ(stateless.base_url(), "https://api.example.com");
  (void)stateless.request_json("POST", "/v1/sessions");
  (void)stateless.request_json("POST", "/v1/sessions/refresh");

  auto reqs = transport->recorded_requests();
  REQUIRE_EQ(reqs.size(), 2U);
  REQUIRE(!get_header(reqs[1].headers, "Cookie").has_value());

  // Two cookie clients sharing the same stateless HttpTransport must keep isolated jars
  AnonHttpClient client_a({
      .base_url = "https://api.example.com",
      .api_key = "pk_a",
      .transport = transport,
      .persist_cookies = true,
  });
  AnonHttpClient client_b({
      .base_url = "https://api.example.com",
      .api_key = "pk_b",
      .transport = transport,
      .persist_cookies = true,
  });

  (void)client_a.request_json("POST", "/v1/sessions");  // call=3 -> asr_cookie_3
  (void)client_b.request_json("POST", "/v1/sessions");  // call=4 -> asr_cookie_4
  (void)client_a.request_json("POST", "/v1/sessions/refresh");
  (void)client_b.request_json("POST", "/v1/sessions/refresh");

  reqs = transport->recorded_requests();
  REQUIRE_EQ(reqs.size(), 6U);
  REQUIRE(!get_header(reqs[3].headers, "Cookie").has_value());  // client_b initial has no cookie from A
  REQUIRE_EQ(*get_header(reqs[4].headers, "Cookie"), "as_refresh=asr_cookie_3");
  REQUIRE_EQ(*get_header(reqs[5].headers, "Cookie"), "as_refresh=asr_cookie_4");
}

TEST_CASE(error_envelope_request_id_and_retry_after) {
  auto transport = std::make_shared<MockHttpTransport>([](const HttpRequest&) -> HttpResponse {
    return HttpResponse{
        .status = 429,
        .headers =
            {
                {"X-Request-Id", "req_rate_123"},
                {"Retry-After", "42"},
            },
        .body = R"({"error":{"code":"rate_limited","message":"Slow down"}})",
    };
  });

  AnonHttpClient client({
      .base_url = "https://api.example.com",
      .api_key = "pk_test",
      .transport = transport,
  });

  bool caught = false;
  try {
    (void)client.request_json("POST", "/v1/sessions");
  } catch (const AnonSessionError& err) {
    caught = true;
    REQUIRE_EQ(err.status(), 429);
    REQUIRE_EQ(err.code(), "rate_limited");
    REQUIRE_EQ(err.message(), "Slow down");
    REQUIRE(err.request_id().has_value());
    REQUIRE_EQ(*err.request_id(), "req_rate_123");
    REQUIRE(err.retry_after().has_value());
    REQUIRE_EQ(*err.retry_after(), 42);
  }
  REQUIRE(caught);
}

int main() {
  return anonsession::test::run_all_tests("http");
}
