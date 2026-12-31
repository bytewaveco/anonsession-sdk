#include <openssl/opensslv.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <vector>

#include "test_harness.hpp"

using namespace anonsession;
using namespace anonsession::test;

namespace {

JsonValue make_anon_payload(
    const std::string& iss,
    const std::string& aud,
    const std::string& sub,
    std::int64_t exp) {
  return JsonValue{
      {"iss", iss},
      {"sub", sub},
      {"aud", aud},
      {"iat", exp - 300},
      {"exp", exp},
      {"jti", "tok_test_001"},
      {"anon", true},
      {"sid", "rfs_test_001"},
      {"ctx", {{"tier", "free"}, {"count", 3}}},
  };
}

std::shared_ptr<MockHttpTransport> make_jwks_transport(
    const std::vector<JwkKey>& keys,
    std::atomic<int>* counter = nullptr) {
  JsonValue jwks = {{"keys", JsonValue::array()}};
  for (const auto& k : keys) {
    jwks["keys"].push_back(jwk_to_json(k));
  }
  const std::string body = jwks.dump();
  return std::make_shared<MockHttpTransport>([body, counter](const HttpRequest&) -> HttpResponse {
    if (counter) counter->fetch_add(1);
    return HttpResponse{.status = 200, .headers = {}, .body = body};
  });
}

}  // namespace

TEST_CASE(base64url_and_peek) {
  const std::vector<std::uint8_t> raw = {0x00, 0x01, 0xfe, 0xff, 0x42, 0x7f};
  const std::string enc = base64url_encode(raw);
  REQUIRE(enc.find('=') == std::string::npos);
  REQUIRE_EQ(base64url_decode(enc), raw);

  auto key = generate_es256_key("k-peek");
  auto jwt = sign_jwt(key, JsonValue{{"iss", "https://iss.example"}, {"aud", {"prj_a", "prj_b"}}, {"anon", true}});
  auto peek = peek_unverified_jwt_claims(jwt);
  REQUIRE(peek.has_value());
  REQUIRE_EQ(*peek->iss, "https://iss.example");
  REQUIRE(peek->aud.has_value());
  REQUIRE_EQ(peek->aud->size(), 2U);
  REQUIRE_EQ((*peek->aud)[1], "prj_b");
  REQUIRE(peek->anon.has_value() && *peek->anon);
}

TEST_CASE(real_openssl_es256_and_rs256_verification) {
  const std::string iss = "https://api.anonsession.com/v1/projects/prj_1";
  const std::int64_t now = 1700000000;

  auto es_key = generate_es256_key("es-kid-1");
  auto rs_key = generate_rs256_key("rs-kid-1");

  std::atomic<int> fetches{0};
  auto transport = make_jwks_transport({es_key.jwk, rs_key.jwk}, &fetches);

  JwksVerifier verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_1",
      .transport = transport,
  });

  // ES256 valid
  const std::string es_jwt = sign_jwt(es_key, make_anon_payload(iss, "prj_1", "prn_es1", now + 300));
  const auto es_claims = verifier.verify_anon_token(es_jwt, now);
  REQUIRE_EQ(es_claims.sub, "prn_es1");
  REQUIRE_EQ(es_claims.jti, "tok_test_001");
  REQUIRE_EQ(es_claims.ctx["tier"].get<std::string>(), "free");

  // RS256 valid (cached JWKS -> zero extra fetches)
  const std::string rs_jwt = sign_jwt(rs_key, make_anon_payload(iss, "prj_1", "prn_rs1", now + 300));
  const auto rs_claims = verifier.verify_anon_token(rs_jwt, now);
  REQUIRE_EQ(rs_claims.sub, "prn_rs1");
  REQUIRE_EQ(fetches.load(), 1);

  // Tampered signature rejected (flip a non-padding character in the 86-char base64url signature)
  std::string tampered = es_jwt;
  auto& flip_char = tampered[tampered.size() - 2];
  flip_char = (flip_char == 'A') ? 'B' : 'A';
  REQUIRE_ERROR(verifier.verify_anon_token(tampered, now), 401, "invalid_signature");

  // Audience array match
  auto aud_arr_payload = make_anon_payload(iss, "prj_1", "prn_aud", now + 300);
  aud_arr_payload["aud"] = JsonValue::array({"other", "prj_1"});
  const std::string aud_arr_jwt = sign_jwt(es_key, aud_arr_payload);
  REQUIRE_EQ(verifier.verify_anon_token(aud_arr_jwt, now).sub, "prn_aud");

  // Wrong audience rejected
  const std::string bad_aud_jwt = sign_jwt(es_key, make_anon_payload(iss, "prj_wrong", "prn_1", now + 300));
  REQUIRE_ERROR(verifier.verify_anon_token(bad_aud_jwt, now), 401, "invalid_audience");

  // Expired beyond clock tolerance (30s)
  const std::string expired_jwt = sign_jwt(es_key, make_anon_payload(iss, "prj_1", "prn_exp", now - 31));
  REQUIRE_ERROR(verifier.verify_anon_token(expired_jwt, now), 401, "token_expired");
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
TEST_CASE(real_openssl_mldsa44_and_mldsa65_verification) {
  REQUIRE(is_native_mldsa_supported());

  const std::string iss = "https://api.anonsession.com/v1/projects/prj_pqc";
  const std::int64_t now = 1700000000;

  auto dsa44 = generate_mldsa_key("ML-DSA-44", "pqc-44-kid");
  auto dsa65 = generate_mldsa_key("ML-DSA-65", "pqc-65-kid");

  REQUIRE_EQ(base64url_decode(*dsa44.jwk.pub).size(), 1312U);
  REQUIRE_EQ(base64url_decode(*dsa65.jwk.pub).size(), 1952U);

  auto transport = make_jwks_transport({dsa44.jwk, dsa65.jwk});
  JwksVerifier verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_pqc",
      .transport = transport,
  });

  const std::string jwt44 = sign_jwt(dsa44, make_anon_payload(iss, "prj_pqc", "prn_pqc44", now + 300));
  REQUIRE_EQ(verifier.verify_anon_token(jwt44, now).sub, "prn_pqc44");

  const std::string jwt65 = sign_jwt(dsa65, make_anon_payload(iss, "prj_pqc", "prn_pqc65", now + 300));
  REQUIRE_EQ(verifier.verify_anon_token(jwt65, now).sub, "prn_pqc65");

  // Tampered ML-DSA signature must fail
  std::string tampered44 = jwt44;
  tampered44[tampered44.size() - 2] = (tampered44[tampered44.size() - 2] == 'A') ? 'B' : 'A';
  REQUIRE_ERROR(verifier.verify_anon_token(tampered44, now), 401, "invalid_signature");

  // Wrong alg in header vs JWK alg must fail with alg_mismatch
  const std::string mismatch = sign_jwt(dsa44, make_anon_payload(iss, "prj_pqc", "prn_bad", now + 300), "ML-DSA-65", "pqc-44-kid");
  REQUIRE_ERROR(verifier.verify_anon_token(mismatch, now), 401, "alg_mismatch");
}
#endif

TEST_CASE(algorithm_confusion_and_custom_verifier) {
  const std::string iss = "https://api.anonsession.com/v1/projects/prj_sec";
  const std::int64_t now = 1700000000;

  auto es_key = generate_es256_key("es-1");
  auto transport = make_jwks_transport({es_key.jwk});
  JwksVerifier verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_sec",
      .transport = transport,
  });

  // Disallowed algs rejected before signature check
  for (const std::string& bad_alg : {"none", "HS256", "EdDSA", ""}) {
    const std::string tok = sign_jwt(es_key, make_anon_payload(iss, "prj_sec", "prn_1", now + 300), bad_alg, "es-1");
    const std::string expected_code = bad_alg.empty() ? "missing_jwt_header" : "disallowed_alg";
    REQUIRE_ERROR(verifier.verify_anon_token(tok, now), 401, expected_code);
  }

  // Header alg != JWK alg rejected
  const std::string mismatch = sign_jwt(es_key, make_anon_payload(iss, "prj_sec", "prn_1", now + 300), "RS256", "es-1");
  REQUIRE_ERROR(verifier.verify_anon_token(mismatch, now), 401, "alg_mismatch");

  // Pluggable verify_algorithm override
  bool custom_invoked = false;
  JwksVerifier custom_verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_sec",
      .transport = transport,
      .verify_algorithm = [&](const std::string& alg,
                              const JwkKey&,
                              std::span<const std::uint8_t>,
                              std::span<const std::uint8_t>) {
        custom_invoked = true;
        return alg == "ES256";
      },
  });
  const std::string tok = sign_jwt(es_key, make_anon_payload(iss, "prj_sec", "prn_custom", now + 300));
  REQUIRE_EQ(custom_verifier.verify_anon_token(tok, now).sub, "prn_custom");
  REQUIRE(custom_invoked);
}

TEST_CASE(key_rotation_and_concurrent_kid_miss) {
  const std::string iss = "https://api.anonsession.com/v1/projects/prj_rot";
  const std::int64_t now = 1700000000;

  auto key1 = generate_es256_key("kid-v1");
  auto key2 = generate_es256_key("kid-v2");

  std::mutex gate_mu;
  std::condition_variable gate_cv;
  int fetch_num = 0;
  bool release_second_fetch = false;

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest&) -> HttpResponse {
    int n = 0;
    {
      std::lock_guard<std::mutex> lock(gate_mu);
      n = ++fetch_num;
    }
    if (n == 1) {
      JsonValue jwks = {{"keys", {jwk_to_json(key1.jwk)}}};
      return HttpResponse{.status = 200, .headers = {}, .body = jwks.dump()};
    }
    {
      std::unique_lock<std::mutex> lock(gate_mu);
      gate_cv.wait(lock, [&]() { return release_second_fetch; });
    }
    JsonValue jwks = {{"keys", {jwk_to_json(key1.jwk), jwk_to_json(key2.jwk)}}};
    return HttpResponse{.status = 200, .headers = {}, .body = jwks.dump()};
  });

  JwksVerifier verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_rot",
      .kid_miss_cooldown_ms = 30'000,
      .transport = transport,
  });

  // Prime cache with kid-v1
  const std::string jwt1 = sign_jwt(key1, make_anon_payload(iss, "prj_rot", "prn_v1", now + 300));
  REQUIRE_EQ(verifier.verify_anon_token(jwt1, now).sub, "prn_v1");

  // Launch 6 concurrent threads verifying newly rotated kid-v2!
  // All 6 MUST coalesce/wait for the single forced refresh and succeed (zero unknown_kid errors).
  const std::string jwt2 = sign_jwt(key2, make_anon_payload(iss, "prj_rot", "prn_v2", now + 300));
  std::atomic<int> successes{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 6; ++i) {
    threads.emplace_back([&]() {
      auto claims = verifier.verify_anon_token(jwt2, now);
      if (claims.sub == "prn_v2") {
        successes.fetch_add(1);
      }
    });
  }

  // Wait briefly so followers queue behind the in-flight forced refresh, then release it
  std::this_thread::sleep_for(std::chrono::milliseconds(40));
  {
    std::lock_guard<std::mutex> lock(gate_mu);
    release_second_fetch = true;
  }
  gate_cv.notify_all();

  for (auto& t : threads) t.join();
  REQUIRE_EQ(successes.load(), 6);
  REQUIRE_EQ(transport->request_count(), 2U);

  // Another unknown kid immediately within cooldown must NOT trigger a 3rd HTTP fetch
  const std::string jwt_unknown = sign_jwt(key2, make_anon_payload(iss, "prj_rot", "prn_u", now + 300), "ES256", "kid-never");
  REQUIRE_ERROR(verifier.verify_anon_token(jwt_unknown, now), 401, "unknown_kid");
  REQUIRE_EQ(transport->request_count(), 2U);
}

TEST_CASE(stale_cache_and_failure_backoff) {
  const std::string iss = "https://api.anonsession.com/v1/projects/prj_stale";
  const std::int64_t now = 1700000000;

  auto key1 = generate_es256_key("kid-stale");
  std::atomic<bool> fail_upstream{false};

  auto transport = std::make_shared<MockHttpTransport>([&](const HttpRequest&) -> HttpResponse {
    if (fail_upstream.load()) {
      return HttpResponse{.status = 503, .headers = {}, .body = "upstream outage"};
    }
    JsonValue jwks = {{"keys", {jwk_to_json(key1.jwk)}}};
    return HttpResponse{.status = 200, .headers = {}, .body = jwks.dump()};
  });

  JwksVerifier verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_stale",
      .cache_ttl_ms = 20,
      .max_stale_ms = 10'000,
      .failure_backoff_ms = 5'000,
      .transport = transport,
  });

  const std::string jwt = sign_jwt(key1, make_anon_payload(iss, "prj_stale", "prn_s", now + 300));
  REQUIRE_EQ(verifier.verify_anon_token(jwt, now).sub, "prn_s");
  REQUIRE_EQ(transport->request_count(), 1U);

  // Let cache become stale and fail upstream
  fail_upstream.store(true);
  std::this_thread::sleep_for(std::chrono::milliseconds(35));

  // First call attempts refresh (request #2), fails, serves stale key, and enters failure backoff
  REQUIRE_EQ(verifier.verify_anon_token(jwt, now).sub, "prn_s");
  REQUIRE_EQ(transport->request_count(), 2U);

  // Subsequent calls during failure_backoff must NOT hammer the failing upstream!
  REQUIRE_EQ(verifier.verify_anon_token(jwt, now).sub, "prn_s");
  REQUIRE_EQ(verifier.verify_anon_token(jwt, now).sub, "prn_s");
  REQUIRE_EQ(transport->request_count(), 2U);

  // Unknown kid during failure_backoff MUST also respect failure_backoff even with kid_miss_cooldown disabled!
  JwksVerifier no_cooldown_verifier({
      .jwks_url = iss + "/.well-known/jwks.json",
      .expected_issuer = iss,
      .expected_audience = "prj_stale",
      .cache_ttl_ms = 20,
      .max_stale_ms = 10'000,
      .kid_miss_cooldown_ms = -1,
      .failure_backoff_ms = 5'000,
      .transport = transport,
  });

  fail_upstream.store(false);
  REQUIRE_EQ(no_cooldown_verifier.verify_anon_token(jwt, now).sub, "prn_s");
  const auto reqs_after_prime = transport->request_count();

  fail_upstream.store(true);
  std::this_thread::sleep_for(std::chrono::milliseconds(35));

  // Trigger failed refresh -> enters failure_backoff while serving eligible stale key
  REQUIRE_EQ(no_cooldown_verifier.verify_anon_token(jwt, now).sub, "prn_s");
  REQUIRE_EQ(transport->request_count(), reqs_after_prime + 1U);

  // Unknown kid during failure_backoff must fail locally with unknown_kid and ZERO extra fetches
  const std::string unknown_jwt =
      sign_jwt(key1, make_anon_payload(iss, "prj_stale", "prn_u", now + 300), "ES256", "kid-missing");
  REQUIRE_ERROR(no_cooldown_verifier.verify_anon_token(unknown_jwt, now), 401, "unknown_kid");
  REQUIRE_EQ(transport->request_count(), reqs_after_prime + 1U);
}

int main() {
  return anonsession::test::run_all_tests("jwks");
}
