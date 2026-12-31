#pragma once

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/rsa.h>

#include <array>
#include <chrono>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "anonsession/anonsession.hpp"

namespace anonsession::test {

struct TestCase {
  std::string name;
  std::function<void()> fn;
};

inline std::vector<TestCase>& registry() {
  static std::vector<TestCase> cases;
  return cases;
}

struct Registrar {
  Registrar(const char* name, std::function<void()> fn) {
    registry().push_back({name, std::move(fn)});
  }
};

class AssertionFailure : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

inline void fail(const char* file, int line, const std::string& msg) {
  std::ostringstream oss;
  oss << file << ":" << line << ": " << msg;
  throw AssertionFailure(oss.str());
}

inline int run_all_tests(const char* suite_name) {
  int passed = 0;
  int failed = 0;
  for (const auto& tc : registry()) {
    try {
      tc.fn();
      ++passed;
    } catch (const std::exception& ex) {
      ++failed;
      std::cerr << "[FAIL] " << suite_name << "::" << tc.name << " - " << ex.what() << "\n";
    } catch (...) {
      ++failed;
      std::cerr << "[FAIL] " << suite_name << "::" << tc.name << " - unknown exception\n";
    }
  }
  std::cout << "[SUITE] " << suite_name << ": " << passed << " passed, " << failed << " failed\n";
  return failed == 0 ? 0 : 1;
}

#define ANON_CONCAT_IMPL(a, b) a##b
#define ANON_CONCAT(a, b) ANON_CONCAT_IMPL(a, b)

#define TEST_CASE(test_name)                                                    \
  static void ANON_CONCAT(test_fn_, __LINE__)();                                \
  static ::anonsession::test::Registrar ANON_CONCAT(test_reg_, __LINE__)(       \
      #test_name, ANON_CONCAT(test_fn_, __LINE__));                             \
  static void ANON_CONCAT(test_fn_, __LINE__)()

#define REQUIRE(cond)                                                           \
  do {                                                                          \
    if (!(cond)) {                                                              \
      ::anonsession::test::fail(__FILE__, __LINE__, "REQUIRE failed: " #cond);  \
    }                                                                           \
  } while (false)

template <typename L, typename R>
inline void check_eq(const L& lhs, const R& rhs, const char* file, int line, const char* expr) {
  if (!(lhs == rhs)) {
    std::ostringstream oss;
    oss << "REQUIRE_EQ failed: " << expr;
    fail(file, line, oss.str());
  }
}

#define REQUIRE_EQ(lhs, rhs)                                                    \
  ::anonsession::test::check_eq((lhs), (rhs), __FILE__, __LINE__, #lhs " != " #rhs)

#define REQUIRE_ERROR(expr, expected_status, expected_code)                     \
  do {                                                                          \
    bool _caught = false;                                                       \
    try {                                                                       \
      (void)(expr);                                                             \
    } catch (const ::anonsession::AnonSessionError& _err) {                     \
      _caught = true;                                                           \
      if (_err.status() != (expected_status) || _err.code() != (expected_code)) { \
        std::ostringstream _oss;                                                \
        _oss << "Expected AnonSessionError(" << (expected_status) << " "        \
             << (expected_code) << "), got (" << _err.status() << " "           \
             << _err.code() << "): " << _err.message();                         \
        ::anonsession::test::fail(__FILE__, __LINE__, _oss.str());              \
      }                                                                         \
    }                                                                           \
    if (!_caught) {                                                             \
      ::anonsession::test::fail(                                                \
          __FILE__, __LINE__, "Expected AnonSessionError was not thrown: " #expr); \
    }                                                                           \
  } while (false)

class MockHttpTransport final : public HttpTransport {
 public:
  using Handler = std::function<HttpResponse(const HttpRequest&)>;

  explicit MockHttpTransport(Handler handler) : handler_(std::move(handler)) {}

  HttpResponse send(const HttpRequest& request) override {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      requests_.push_back(request);
    }
    return handler_(request);
  }

  std::vector<HttpRequest> recorded_requests() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return requests_;
  }

  std::size_t request_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return requests_.size();
  }

  void set_handler(Handler handler) {
    std::lock_guard<std::mutex> lock(mutex_);
    handler_ = std::move(handler);
  }

 private:
  mutable std::mutex mutex_;
  Handler handler_;
  std::vector<HttpRequest> requests_;
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct BnDeleter {
  void operator()(BIGNUM* p) const noexcept { BN_free(p); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;

struct TestSigningKey {
  std::string alg;
  std::string kid;
  EvpPkeyPtr pkey;
  JwkKey jwk;
};

inline JsonValue jwk_to_json(const JwkKey& k) {
  JsonValue j = {{"kty", k.kty}};
  if (k.kid) j["kid"] = *k.kid;
  if (k.alg) j["alg"] = *k.alg;
  if (k.use) j["use"] = *k.use;
  if (k.crv) j["crv"] = *k.crv;
  if (k.x) j["x"] = *k.x;
  if (k.y) j["y"] = *k.y;
  if (k.n) j["n"] = *k.n;
  if (k.e) j["e"] = *k.e;
  if (k.pub) j["pub"] = *k.pub;
  return j;
}

inline TestSigningKey generate_es256_key(std::string kid) {
  EvpPkeyPtr pkey(EVP_EC_gen("P-256"));
  REQUIRE(pkey != nullptr);

  std::size_t pub_len = 0;
  REQUIRE(EVP_PKEY_get_octet_string_param(
              pkey.get(), OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pub_len) == 1);
  std::vector<std::uint8_t> pub(pub_len);
  REQUIRE(EVP_PKEY_get_octet_string_param(
              pkey.get(), OSSL_PKEY_PARAM_PUB_KEY, pub.data(), pub.size(), &pub_len) == 1);
  REQUIRE_EQ(pub_len, 65U);
  REQUIRE_EQ(pub[0], 0x04U);

  JwkKey jwk;
  jwk.kty = "EC";
  jwk.kid = kid;
  jwk.alg = "ES256";
  jwk.use = "sig";
  jwk.crv = "P-256";
  jwk.x = base64url_encode(std::span<const std::uint8_t>(pub.data() + 1, 32));
  jwk.y = base64url_encode(std::span<const std::uint8_t>(pub.data() + 33, 32));

  return TestSigningKey{"ES256", std::move(kid), std::move(pkey), std::move(jwk)};
}

inline TestSigningKey generate_rs256_key(std::string kid) {
  EvpPkeyPtr pkey(EVP_RSA_gen(2048));
  REQUIRE(pkey != nullptr);

  BIGNUM* raw_n = nullptr;
  BIGNUM* raw_e = nullptr;
  REQUIRE(EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_N, &raw_n) == 1);
  REQUIRE(EVP_PKEY_get_bn_param(pkey.get(), OSSL_PKEY_PARAM_RSA_E, &raw_e) == 1);
  BnPtr bn_n(raw_n);
  BnPtr bn_e(raw_e);

  std::vector<std::uint8_t> n_bytes(static_cast<std::size_t>(BN_num_bytes(bn_n.get())));
  std::vector<std::uint8_t> e_bytes(static_cast<std::size_t>(BN_num_bytes(bn_e.get())));
  BN_bn2bin(bn_n.get(), n_bytes.data());
  BN_bn2bin(bn_e.get(), e_bytes.data());

  JwkKey jwk;
  jwk.kty = "RSA";
  jwk.kid = kid;
  jwk.alg = "RS256";
  jwk.use = "sig";
  jwk.n = base64url_encode(n_bytes);
  jwk.e = base64url_encode(e_bytes);

  return TestSigningKey{"RS256", std::move(kid), std::move(pkey), std::move(jwk)};
}

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
inline TestSigningKey generate_mldsa_key(std::string alg, std::string kid) {
  EvpPkeyCtxPtr kctx(EVP_PKEY_CTX_new_from_name(nullptr, alg.c_str(), nullptr));
  REQUIRE(kctx != nullptr);
  REQUIRE(EVP_PKEY_keygen_init(kctx.get()) == 1);
  EVP_PKEY* raw_pkey = nullptr;
  REQUIRE(EVP_PKEY_keygen(kctx.get(), &raw_pkey) == 1);
  EvpPkeyPtr pkey(raw_pkey);

  std::size_t pub_len = 0;
  REQUIRE(EVP_PKEY_get_raw_public_key(pkey.get(), nullptr, &pub_len) == 1);
  std::vector<std::uint8_t> pub(pub_len);
  REQUIRE(EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) == 1);

  JwkKey jwk;
  jwk.kty = "AKP";
  jwk.kid = kid;
  jwk.alg = alg;
  jwk.use = "sig";
  jwk.pub = base64url_encode(pub);

  return TestSigningKey{std::move(alg), std::move(kid), std::move(pkey), std::move(jwk)};
}
#endif

inline std::vector<std::uint8_t> der_ecdsa_to_p1363(const std::vector<std::uint8_t>& der) {
  // Parse ASN.1 DER: 0x30 <len> 0x02 <r_len> <r> 0x02 <s_len> <s>
  REQUIRE(der.size() >= 8);
  REQUIRE_EQ(der[0], 0x30U);
  std::size_t pos = 2;
  auto read_int = [&](std::uint8_t* dst32) {
    REQUIRE(pos + 2 <= der.size());
    REQUIRE_EQ(der[pos], 0x02U);
    std::size_t len = der[pos + 1];
    pos += 2;
    REQUIRE(pos + len <= der.size());
    std::size_t start = pos;
    while (len > 32 && der[start] == 0x00) {
      ++start;
      --len;
    }
    REQUIRE(len <= 32);
    std::memset(dst32, 0, 32);
    std::memcpy(dst32 + (32 - len), der.data() + start, len);
    pos += der[pos - 1];
  };

  std::vector<std::uint8_t> p1363(64, 0);
  read_int(p1363.data());
  read_int(p1363.data() + 32);
  return p1363;
}

inline std::string sign_jwt(
    const TestSigningKey& key,
    const JsonValue& payload,
    std::optional<std::string> header_alg_override = std::nullopt,
    std::optional<std::string> header_kid_override = std::nullopt) {
  JsonValue header = {
      {"typ", "JWT"},
      {"alg", header_alg_override.value_or(key.alg)},
      {"kid", header_kid_override.value_or(key.kid)},
  };
  const std::string header_str = header.dump();
  const std::string payload_str = payload.dump();
  const std::string h_b64 = base64url_encode(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(header_str.data()), header_str.size()));
  const std::string p_b64 = base64url_encode(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(payload_str.data()), payload_str.size()));
  const std::string signing_input = h_b64 + "." + p_b64;

  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  REQUIRE(mdctx != nullptr);

  std::vector<std::uint8_t> sig;
  if (key.alg == "ES256" || key.alg == "RS256") {
    REQUIRE(EVP_DigestSignInit(mdctx.get(), nullptr, EVP_sha256(), nullptr, key.pkey.get()) == 1);
    std::size_t sig_len = 0;
    REQUIRE(EVP_DigestSign(
                mdctx.get(),
                nullptr,
                &sig_len,
                reinterpret_cast<const unsigned char*>(signing_input.data()),
                signing_input.size()) == 1);
    sig.resize(sig_len);
    REQUIRE(EVP_DigestSign(
                mdctx.get(),
                sig.data(),
                &sig_len,
                reinterpret_cast<const unsigned char*>(signing_input.data()),
                signing_input.size()) == 1);
    sig.resize(sig_len);
    if (key.alg == "ES256") {
      sig = der_ecdsa_to_p1363(sig);
    }
  } else {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    REQUIRE(EVP_DigestSignInit_ex(
                mdctx.get(), nullptr, nullptr, nullptr, nullptr, key.pkey.get(), nullptr) == 1);
    std::size_t sig_len = 0;
    REQUIRE(EVP_DigestSign(
                mdctx.get(),
                nullptr,
                &sig_len,
                reinterpret_cast<const unsigned char*>(signing_input.data()),
                signing_input.size()) == 1);
    sig.resize(sig_len);
    REQUIRE(EVP_DigestSign(
                mdctx.get(),
                sig.data(),
                &sig_len,
                reinterpret_cast<const unsigned char*>(signing_input.data()),
                signing_input.size()) == 1);
    sig.resize(sig_len);
#else
    REQUIRE(false);
#endif
  }

  return signing_input + "." + base64url_encode(sig);
}

inline std::string sign_webhook_header(
    const std::string& secret,
    std::int64_t timestamp,
    std::string_view raw_body) {
  std::string payload = std::to_string(timestamp) + "." + std::string(raw_body);
  std::array<std::uint8_t, EVP_MAX_MD_SIZE> mac{};
  std::size_t mac_len = 0;
  REQUIRE(EVP_Q_mac(
              nullptr,
              "HMAC",
              nullptr,
              "SHA256",
              nullptr,
              secret.data(),
              secret.size(),
              reinterpret_cast<const unsigned char*>(payload.data()),
              payload.size(),
              mac.data(),
              mac.size(),
              &mac_len) != nullptr);

  static constexpr char kHex[] = "0123456789abcdef";
  std::string hex;
  hex.reserve(mac_len * 2);
  for (std::size_t i = 0; i < mac_len; ++i) {
    hex.push_back(kHex[(mac[i] >> 4) & 0x0f]);
    hex.push_back(kHex[mac[i] & 0x0f]);
  }
  return "t=" + std::to_string(timestamp) + ",v1=" + hex;
}

inline std::int64_t now_unix_sec() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace anonsession::test
