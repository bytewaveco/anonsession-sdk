#include "anonsession/jwks.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/param_build.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

#include "anonsession/error.hpp"
#include "anonsession/policy.hpp"

namespace anonsession {

namespace {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct OsslParamBldDeleter {
  void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct OsslParamDeleter {
  void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct BnDeleter {
  void operator()(BIGNUM* p) const noexcept { BN_free(p); }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using OsslParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, OsslParamBldDeleter>;
using OsslParamPtr = std::unique_ptr<OSSL_PARAM, OsslParamDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;

std::int64_t current_unix_seconds() noexcept {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

int decode_b64url_char(char c) noexcept {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return (c - 'a') + 26;
  if (c >= '0' && c <= '9') return (c - '0') + 52;
  if (c == '-') return 62;
  if (c == '_') return 63;
  return -1;
}

std::optional<std::vector<std::uint8_t>> p1363_p256_to_der(
    std::span<const std::uint8_t> sig) {
  if (sig.size() != 64) {
    return std::nullopt;
  }

  auto encode_integer = [](std::span<const std::uint8_t> raw,
                           std::vector<std::uint8_t>& out) -> bool {
    std::size_t first_nonzero = 0;
    while (first_nonzero < raw.size() && raw[first_nonzero] == 0) {
      ++first_nonzero;
    }
    if (first_nonzero == raw.size()) {
      // r or s == 0 is invalid for ECDSA
      return false;
    }
    const std::size_t trimmed_len = raw.size() - first_nonzero;
    const bool needs_pad = (raw[first_nonzero] & 0x80U) != 0;
    out.push_back(0x02);
    out.push_back(static_cast<std::uint8_t>(trimmed_len + (needs_pad ? 1 : 0)));
    if (needs_pad) {
      out.push_back(0x00);
    }
    out.insert(out.end(), raw.begin() + static_cast<std::ptrdiff_t>(first_nonzero), raw.end());
    return true;
  };

  std::vector<std::uint8_t> inner;
  inner.reserve(70);
  if (!encode_integer(sig.subspan(0, 32), inner) || !encode_integer(sig.subspan(32, 32), inner)) {
    return std::nullopt;
  }

  std::vector<std::uint8_t> der;
  der.reserve(2 + inner.size());
  der.push_back(0x30);
  der.push_back(static_cast<std::uint8_t>(inner.size()));
  der.insert(der.end(), inner.begin(), inner.end());
  return der;
}

bool verify_es256(
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature) {
  if (!jwk.x.has_value() || !jwk.y.has_value() || signature.size() != 64) {
    return false;
  }
  if (jwk.crv.has_value() && !jwk.crv->empty() && *jwk.crv != "P-256") {
    return false;
  }

  std::vector<std::uint8_t> x_bytes;
  std::vector<std::uint8_t> y_bytes;
  try {
    x_bytes = base64url_decode(*jwk.x);
    y_bytes = base64url_decode(*jwk.y);
  } catch (const AnonSessionError&) {
    return false;
  }
  if (x_bytes.empty() || x_bytes.size() > 32 || y_bytes.empty() || y_bytes.size() > 32) {
    return false;
  }

  std::array<std::uint8_t, 65> uncompressed{};
  uncompressed[0] = 0x04;
  std::memcpy(uncompressed.data() + 1 + (32 - x_bytes.size()), x_bytes.data(), x_bytes.size());
  std::memcpy(uncompressed.data() + 33 + (32 - y_bytes.size()), y_bytes.data(), y_bytes.size());

  OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
  if (!bld) return false;
  if (OSSL_PARAM_BLD_push_utf8_string(
          bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0) != 1 ||
      OSSL_PARAM_BLD_push_octet_string(
          bld.get(), OSSL_PKEY_PARAM_PUB_KEY, uncompressed.data(), uncompressed.size()) != 1) {
    ERR_clear_error();
    return false;
  }

  OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
  if (!params) {
    ERR_clear_error();
    return false;
  }

  EvpPkeyCtxPtr fromdata_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
  if (!fromdata_ctx || EVP_PKEY_fromdata_init(fromdata_ctx.get()) <= 0) {
    ERR_clear_error();
    return false;
  }

  EVP_PKEY* raw_pkey = nullptr;
  if (EVP_PKEY_fromdata(fromdata_ctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0 ||
      raw_pkey == nullptr) {
    ERR_clear_error();
    return false;
  }
  EvpPkeyPtr pkey(raw_pkey);

  EvpPkeyCtxPtr check_ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr));
  if (!check_ctx || EVP_PKEY_public_check(check_ctx.get()) != 1) {
    ERR_clear_error();
    return false;
  }

  auto der = p1363_p256_to_der(signature);
  if (!der.has_value()) {
    return false;
  }

  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx) {
    ERR_clear_error();
    return false;
  }

  if (EVP_DigestVerifyInit(mdctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) != 1) {
    ERR_clear_error();
    return false;
  }

  const int rc = EVP_DigestVerify(
      mdctx.get(), der->data(), der->size(), signing_input.data(), signing_input.size());
  if (rc != 1) {
    ERR_clear_error();
    return false;
  }
  return true;
}

bool verify_rs256(
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature) {
  if (!jwk.n.has_value() || !jwk.e.has_value() || signature.empty()) {
    return false;
  }

  std::vector<std::uint8_t> n_bytes;
  std::vector<std::uint8_t> e_bytes;
  try {
    n_bytes = base64url_decode(*jwk.n);
    e_bytes = base64url_decode(*jwk.e);
  } catch (const AnonSessionError&) {
    return false;
  }
  if (n_bytes.empty() || e_bytes.empty()) {
    return false;
  }

  BnPtr bn_n(BN_bin2bn(n_bytes.data(), static_cast<int>(n_bytes.size()), nullptr));
  BnPtr bn_e(BN_bin2bn(e_bytes.data(), static_cast<int>(e_bytes.size()), nullptr));
  if (!bn_n || !bn_e || BN_is_zero(bn_n.get()) || BN_is_zero(bn_e.get()) || BN_is_one(bn_e.get())) {
    ERR_clear_error();
    return false;
  }

  OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
  if (!bld) return false;
  if (OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) != 1 ||
      OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()) != 1) {
    ERR_clear_error();
    return false;
  }

  OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
  if (!params) {
    ERR_clear_error();
    return false;
  }

  EvpPkeyCtxPtr fromdata_ctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
  if (!fromdata_ctx || EVP_PKEY_fromdata_init(fromdata_ctx.get()) <= 0) {
    ERR_clear_error();
    return false;
  }

  EVP_PKEY* raw_pkey = nullptr;
  if (EVP_PKEY_fromdata(fromdata_ctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) <= 0 ||
      raw_pkey == nullptr) {
    ERR_clear_error();
    return false;
  }
  EvpPkeyPtr pkey(raw_pkey);

  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx) {
    ERR_clear_error();
    return false;
  }

  EVP_PKEY_CTX* verify_pctx = nullptr;
  if (EVP_DigestVerifyInit(mdctx.get(), &verify_pctx, EVP_sha256(), nullptr, pkey.get()) != 1) {
    ERR_clear_error();
    return false;
  }
  if (verify_pctx != nullptr &&
      EVP_PKEY_CTX_set_rsa_padding(verify_pctx, RSA_PKCS1_PADDING) <= 0) {
    ERR_clear_error();
    return false;
  }

  const int rc = EVP_DigestVerify(
      mdctx.get(), signature.data(), signature.size(), signing_input.data(), signing_input.size());
  if (rc != 1) {
    ERR_clear_error();
    return false;
  }
  return true;
}

bool is_mldsa_alg_supported_runtime(const char* alg_name) noexcept {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, alg_name, nullptr));
  if (!ctx) {
    ERR_clear_error();
    return false;
  }
  return true;
#else
  (void)alg_name;
  return false;
#endif
}

bool verify_mldsa(
    const std::string& alg,
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature) {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
  if (!is_mldsa_alg_supported_runtime(alg.c_str())) {
    throw AnonSessionError(
        501,
        "pqc_runtime_unsupported",
        "OpenSSL runtime does not support " + alg +
            "; use OpenSSL 3.5+ with ML-DSA or provide verify_algorithm");
  }

  if (!jwk.pub.has_value() || jwk.pub->empty()) {
    return false;
  }

  std::vector<std::uint8_t> raw_pub;
  try {
    raw_pub = base64url_decode(*jwk.pub);
  } catch (const AnonSessionError&) {
    return false;
  }

  const std::size_t expected_pub_len = (alg == "ML-DSA-44") ? 1312U : 1952U;
  if (raw_pub.size() != expected_pub_len) {
    return false;
  }

  EvpPkeyPtr pkey(EVP_PKEY_new_raw_public_key_ex(
      nullptr, alg.c_str(), nullptr, raw_pub.data(), raw_pub.size()));
  if (!pkey) {
    ERR_clear_error();
    return false;
  }

  EvpMdCtxPtr mdctx(EVP_MD_CTX_new());
  if (!mdctx) {
    ERR_clear_error();
    return false;
  }

  if (EVP_DigestVerifyInit_ex(
          mdctx.get(), nullptr, nullptr, nullptr, nullptr, pkey.get(), nullptr) != 1) {
    ERR_clear_error();
    return false;
  }

  const int rc = EVP_DigestVerify(
      mdctx.get(), signature.data(), signature.size(), signing_input.data(), signing_input.size());
  if (rc != 1) {
    ERR_clear_error();
    return false;
  }
  return true;
#else
  (void)jwk;
  (void)signing_input;
  (void)signature;
  throw AnonSessionError(
      501,
      "pqc_runtime_unsupported",
      "OpenSSL runtime (< 3.5) does not natively support " + alg +
          "; upgrade to OpenSSL 3.5+ or provide verify_algorithm");
#endif
}

std::optional<std::string> opt_json_string(const JsonValue& obj, const char* key) {
  auto it = obj.find(key);
  if (it == obj.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

JwkKey parse_jwk_key(const JsonValue& j) {
  JwkKey key;
  key.kty = opt_json_string(j, "kty").value_or("");
  key.kid = opt_json_string(j, "kid");
  key.alg = opt_json_string(j, "alg");
  key.use = opt_json_string(j, "use");
  key.crv = opt_json_string(j, "crv");
  key.x = opt_json_string(j, "x");
  key.y = opt_json_string(j, "y");
  key.n = opt_json_string(j, "n");
  key.e = opt_json_string(j, "e");
  key.pub = opt_json_string(j, "pub");
  return key;
}

}  // namespace

std::vector<std::uint8_t> base64url_decode(std::string_view input) {
  while (!input.empty() && input.back() == '=') {
    input.remove_suffix(1);
  }
  if (input.size() % 4 == 1) {
    throw AnonSessionError(401, "malformed_jwt", "Invalid base64url encoding length");
  }

  std::vector<std::uint8_t> out;
  out.reserve((input.size() * 3) / 4);

  std::size_t i = 0;
  while (i + 4 <= input.size()) {
    const int v0 = decode_b64url_char(input[i]);
    const int v1 = decode_b64url_char(input[i + 1]);
    const int v2 = decode_b64url_char(input[i + 2]);
    const int v3 = decode_b64url_char(input[i + 3]);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw AnonSessionError(401, "malformed_jwt", "Invalid base64url character");
    }
    const std::uint32_t triple = (static_cast<std::uint32_t>(v0) << 18) |
                                 (static_cast<std::uint32_t>(v1) << 12) |
                                 (static_cast<std::uint32_t>(v2) << 6) |
                                 static_cast<std::uint32_t>(v3);
    out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xffU));
    out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xffU));
    out.push_back(static_cast<std::uint8_t>(triple & 0xffU));
    i += 4;
  }

  const std::size_t rem = input.size() - i;
  if (rem == 2) {
    const int v0 = decode_b64url_char(input[i]);
    const int v1 = decode_b64url_char(input[i + 1]);
    if (v0 < 0 || v1 < 0) {
      throw AnonSessionError(401, "malformed_jwt", "Invalid base64url character");
    }
    out.push_back(static_cast<std::uint8_t>((v0 << 2) | (v1 >> 4)));
  } else if (rem == 3) {
    const int v0 = decode_b64url_char(input[i]);
    const int v1 = decode_b64url_char(input[i + 1]);
    const int v2 = decode_b64url_char(input[i + 2]);
    if (v0 < 0 || v1 < 0 || v2 < 0) {
      throw AnonSessionError(401, "malformed_jwt", "Invalid base64url character");
    }
    out.push_back(static_cast<std::uint8_t>((v0 << 2) | (v1 >> 4)));
    out.push_back(static_cast<std::uint8_t>(((v1 & 0x0f) << 4) | (v2 >> 2)));
  }

  return out;
}

std::string base64url_encode(std::span<const std::uint8_t> bytes) {
  static constexpr char kTable[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  std::string out;
  out.reserve(((bytes.size() + 2) / 3) * 4);

  std::size_t i = 0;
  while (i + 3 <= bytes.size()) {
    const std::uint32_t triple = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                                 (static_cast<std::uint32_t>(bytes[i + 1]) << 8) |
                                 static_cast<std::uint32_t>(bytes[i + 2]);
    out.push_back(kTable[(triple >> 18) & 0x3fU]);
    out.push_back(kTable[(triple >> 12) & 0x3fU]);
    out.push_back(kTable[(triple >> 6) & 0x3fU]);
    out.push_back(kTable[triple & 0x3fU]);
    i += 3;
  }

  const std::size_t rem = bytes.size() - i;
  if (rem == 1) {
    const std::uint32_t v = static_cast<std::uint32_t>(bytes[i]) << 16;
    out.push_back(kTable[(v >> 18) & 0x3fU]);
    out.push_back(kTable[(v >> 12) & 0x3fU]);
  } else if (rem == 2) {
    const std::uint32_t v = (static_cast<std::uint32_t>(bytes[i]) << 16) |
                            (static_cast<std::uint32_t>(bytes[i + 1]) << 8);
    out.push_back(kTable[(v >> 18) & 0x3fU]);
    out.push_back(kTable[(v >> 12) & 0x3fU]);
    out.push_back(kTable[(v >> 6) & 0x3fU]);
  }

  return out;
}

std::optional<UnverifiedJwtPeek> peek_unverified_jwt_claims(std::string_view token) {
  const std::size_t dot1 = token.find('.');
  if (dot1 == std::string_view::npos) return std::nullopt;
  const std::size_t dot2 = token.find('.', dot1 + 1);
  if (dot2 == std::string_view::npos) return std::nullopt;
  if (token.find('.', dot2 + 1) != std::string_view::npos) return std::nullopt;

  const std::string_view payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
  if (payload_b64.empty()) return std::nullopt;

  std::vector<std::uint8_t> raw;
  try {
    raw = base64url_decode(payload_b64);
  } catch (const AnonSessionError&) {
    return std::nullopt;
  }

  auto parsed = JsonValue::parse(raw.begin(), raw.end(), nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    return std::nullopt;
  }

  UnverifiedJwtPeek peek;
  if (auto it = parsed.find("iss"); it != parsed.end() && it->is_string()) {
    peek.iss = it->get<std::string>();
  }
  if (auto it = parsed.find("aud"); it != parsed.end()) {
    if (it->is_string()) {
      peek.aud = std::vector<std::string>{it->get<std::string>()};
    } else if (it->is_array()) {
      std::vector<std::string> list;
      bool all_strings = true;
      for (const auto& elem : *it) {
        if (!elem.is_string()) {
          all_strings = false;
          break;
        }
        list.push_back(elem.get<std::string>());
      }
      if (all_strings) {
        peek.aud = std::move(list);
      }
    }
  }
  if (auto it = parsed.find("anon"); it != parsed.end() && it->is_boolean()) {
    peek.anon = it->get<bool>();
  }

  return peek;
}

bool is_native_mldsa_supported() noexcept {
  return is_mldsa_alg_supported_runtime("ML-DSA-44") &&
         is_mldsa_alg_supported_runtime("ML-DSA-65");
}

bool verify_signature_with_key(
    const std::string& alg,
    const JwkKey& jwk,
    std::span<const std::uint8_t> signing_input,
    std::span<const std::uint8_t> signature) {
  if (alg == "ES256") {
    return verify_es256(jwk, signing_input, signature);
  }
  if (alg == "RS256") {
    return verify_rs256(jwk, signing_input, signature);
  }
  if (alg == "ML-DSA-44" || alg == "ML-DSA-65") {
    return verify_mldsa(alg, jwk, signing_input, signature);
  }
  return false;
}

JwksVerifier::JwksVerifier(JwksVerifierOptions opts)
    : jwks_url_(std::move(opts.jwks_url)),
      expected_issuer_(std::move(opts.expected_issuer)),
      expected_audience_(std::move(opts.expected_audience)),
      cache_ttl_(opts.cache_ttl_ms > 0 ? opts.cache_ttl_ms : 5 * 60 * 1000),
      max_stale_(opts.max_stale_ms > 0 ? opts.max_stale_ms : 60 * 60 * 1000),
      kid_miss_cooldown_(
          opts.kid_miss_cooldown_ms < 0 ? 0
                                        : (opts.kid_miss_cooldown_ms == 0 ? 30 * 1000
                                                                          : opts.kid_miss_cooldown_ms)),
      failure_backoff_(
          opts.failure_backoff_ms < 0 ? 0
                                      : (opts.failure_backoff_ms == 0 ? 30 * 1000
                                                                      : opts.failure_backoff_ms)),
      clock_tolerance_seconds_(opts.clock_tolerance_seconds),
      transport_(opts.transport ? std::move(opts.transport)
                                : std::make_shared<CurlHttpTransport>()),
      custom_verify_(std::move(opts.verify_algorithm)) {}

std::map<std::string, JwkKey> JwksVerifier::fetch_keys() {
  HttpRequest req;
  req.method = "GET";
  req.url = jwks_url_;
  req.headers.emplace_back("Accept", "application/jwk-set+json, application/json");

  HttpResponse res;
  try {
    res = transport_->send(req);
  } catch (const AnonSessionError& err) {
    throw AnonSessionError(
        err.status() == 0 ? 503 : err.status(),
        "jwks_fetch_failed",
        "JWKS fetch failed: " + err.message());
  }

  if (res.status < 200 || res.status >= 300) {
    throw AnonSessionError(
        res.status, "jwks_fetch_failed", "JWKS fetch failed (" + std::to_string(res.status) + ")");
  }

  auto doc = JsonValue::parse(res.body, nullptr, false);
  if (doc.is_discarded() || !doc.is_object()) {
    throw AnonSessionError(502, "jwks_fetch_failed", "JWKS JSON parse failed");
  }

  std::map<std::string, JwkKey> next;
  if (auto keys_it = doc.find("keys"); keys_it != doc.end() && keys_it->is_array()) {
    for (const auto& entry : *keys_it) {
      if (!entry.is_object()) continue;
      JwkKey key = parse_jwk_key(entry);
      if (key.kid.has_value() && !key.kid->empty()) {
        std::string kid = *key.kid;
        next.insert_or_assign(std::move(kid), std::move(key));
      }
    }
  }
  return next;
}

void JwksVerifier::complete_inflight_refresh(std::shared_ptr<InflightRefresh> flight) {
  std::map<std::string, JwkKey> keys;
  std::exception_ptr fetch_err;
  try {
    keys = fetch_keys();
  } catch (...) {
    fetch_err = std::current_exception();
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    if (!fetch_err) {
      cached_keys_ = std::move(keys);
      cached_at_ = now;
      has_cached_at_ = true;
      has_last_failed_refresh_ = false;
    } else {
      last_failed_refresh_ = now;
      has_last_failed_refresh_ = true;
    }
    if (inflight_ == flight) {
      inflight_.reset();
    }
  }

  {
    std::lock_guard<std::mutex> flight_lock(flight->mutex);
    flight->error = fetch_err;
    flight->done = true;
  }
  flight->cv.notify_all();

  if (fetch_err) {
    std::rethrow_exception(fetch_err);
  }
}

void JwksVerifier::refresh_keys() {
  std::shared_ptr<InflightRefresh> flight;
  bool is_leader = false;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (inflight_) {
      flight = inflight_;
    } else {
      flight = std::make_shared<InflightRefresh>();
      inflight_ = flight;
      is_leader = true;
    }
  }

  if (!is_leader) {
    std::unique_lock<std::mutex> flight_lock(flight->mutex);
    flight->cv.wait(flight_lock, [&]() { return flight->done; });
    if (flight->error) {
      std::rethrow_exception(flight->error);
    }
    return;
  }

  complete_inflight_refresh(std::move(flight));
}

std::optional<JwkKey> JwksVerifier::get_key(const std::string& kid) {
  std::shared_ptr<InflightRefresh> stale_wait_flight;
  std::shared_ptr<InflightRefresh> stale_lead_flight;
  std::shared_ptr<InflightRefresh> kid_miss_wait_flight;
  std::shared_ptr<InflightRefresh> kid_miss_lead_flight;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now = std::chrono::steady_clock::now();
    const bool has_keys = !cached_keys_.empty();
    const auto age =
        has_cached_at_ ? (now - cached_at_) : std::chrono::steady_clock::duration::max();
    const bool stale = !has_cached_at_ || age > cache_ttl_;
    const bool within_max_stale = has_cached_at_ && age <= max_stale_;
    const bool in_failure_backoff = has_keys && within_max_stale && has_last_failed_refresh_ &&
                                    (now - last_failed_refresh_) < failure_backoff_;

    if (has_keys && (!stale || in_failure_backoff)) {
      if (auto it = cached_keys_.find(kid); it != cached_keys_.end()) {
        return it->second;
      }
    }

    if ((!has_keys || stale) && !in_failure_backoff) {
      if (inflight_) {
        stale_wait_flight = inflight_;
      } else {
        stale_lead_flight = std::make_shared<InflightRefresh>();
        inflight_ = stale_lead_flight;
      }
    } else if (inflight_) {
      kid_miss_wait_flight = inflight_;
    } else {
      const bool can_force =
          !in_failure_backoff &&
          (!has_last_forced_refresh_ || (now - last_forced_refresh_) >= kid_miss_cooldown_);
      if (can_force) {
        last_forced_refresh_ = now;
        has_last_forced_refresh_ = true;
        kid_miss_lead_flight = std::make_shared<InflightRefresh>();
        inflight_ = kid_miss_lead_flight;
      } else {
        return std::nullopt;
      }
    }
  }

  if (stale_lead_flight || stale_wait_flight) {
    try {
      if (stale_lead_flight) {
        complete_inflight_refresh(std::move(stale_lead_flight));
      } else {
        std::unique_lock<std::mutex> flight_lock(stale_wait_flight->mutex);
        stale_wait_flight->cv.wait(flight_lock, [&]() { return stale_wait_flight->done; });
        if (stale_wait_flight->error) {
          std::rethrow_exception(stale_wait_flight->error);
        }
      }
    } catch (...) {
      bool eligible_stale = false;
      {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = std::chrono::steady_clock::now();
        eligible_stale =
            !cached_keys_.empty() && has_cached_at_ && (now - cached_at_) <= max_stale_;
      }
      if (!eligible_stale) {
        throw;
      }
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = cached_keys_.find(kid); it != cached_keys_.end()) {
      return it->second;
    }
    return std::nullopt;
  }

  if (kid_miss_wait_flight) {
    std::unique_lock<std::mutex> flight_lock(kid_miss_wait_flight->mutex);
    kid_miss_wait_flight->cv.wait(flight_lock, [&]() { return kid_miss_wait_flight->done; });
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = cached_keys_.find(kid); it != cached_keys_.end()) {
      return it->second;
    }
    return std::nullopt;
  }

  if (kid_miss_lead_flight) {
    try {
      complete_inflight_refresh(std::move(kid_miss_lead_flight));
    } catch (...) {
      return std::nullopt;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = cached_keys_.find(kid); it != cached_keys_.end()) {
      return it->second;
    }
  }

  return std::nullopt;
}

JsonObject JwksVerifier::verify_claims(std::string_view token, const VerifyJwtOptions& opts) {
  const std::size_t dot1 = token.find('.');
  if (dot1 == std::string_view::npos) {
    throw AnonSessionError(401, "malformed_jwt", "JWT must have 3 segments");
  }
  const std::size_t dot2 = token.find('.', dot1 + 1);
  if (dot2 == std::string_view::npos || token.find('.', dot2 + 1) != std::string_view::npos) {
    throw AnonSessionError(401, "malformed_jwt", "JWT must have 3 segments");
  }

  const std::string_view header_b64 = token.substr(0, dot1);
  const std::string_view payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
  const std::string_view sig_b64 = token.substr(dot2 + 1);
  if (header_b64.empty() || payload_b64.empty() || sig_b64.empty()) {
    throw AnonSessionError(401, "malformed_jwt", "JWT must have 3 non-empty segments");
  }

  const auto header_bytes = base64url_decode(header_b64);
  auto header_json = JsonValue::parse(header_bytes.begin(), header_bytes.end(), nullptr, false);
  if (header_json.is_discarded() || !header_json.is_object()) {
    throw AnonSessionError(401, "malformed_jwt", "JWT header is not valid base64url JSON");
  }

  const auto header_alg = opt_json_string(header_json, "alg");
  const auto header_kid = opt_json_string(header_json, "kid");

  const auto pre_check = policy::validate_jwt_header_policy(
      header_alg.has_value() ? std::optional<std::string_view>(*header_alg) : std::nullopt,
      header_kid.has_value() ? std::optional<std::string_view>(*header_kid) : std::nullopt,
      std::nullopt);
  if (!pre_check.ok) {
    throw AnonSessionError(401, pre_check.code, "Invalid JWT header (" + pre_check.code + ")");
  }

  const std::string& alg = *header_alg;
  const std::string& kid = *header_kid;

  auto jwk = get_key(kid);
  if (!jwk.has_value()) {
    throw AnonSessionError(401, "unknown_kid", "Unknown signing key: " + kid);
  }

  const auto jwk_check = policy::validate_jwt_header_policy(
      alg,
      kid,
      jwk->alg.has_value() ? std::optional<std::string_view>(*jwk->alg) : std::nullopt);
  if (!jwk_check.ok) {
    throw AnonSessionError(401, jwk_check.code, "JWT alg does not match JWK alg");
  }

  const auto signature = base64url_decode(sig_b64);
  const std::string_view signing_input_sv = token.substr(0, dot2);
  const std::span<const std::uint8_t> signing_input(
      reinterpret_cast<const std::uint8_t*>(signing_input_sv.data()), signing_input_sv.size());

  const bool valid = custom_verify_
                         ? custom_verify_(alg, *jwk, signing_input, signature)
                         : verify_signature_with_key(alg, *jwk, signing_input, signature);
  if (!valid) {
    throw AnonSessionError(401, "invalid_signature", "JWT signature verification failed");
  }

  const auto payload_bytes = base64url_decode(payload_b64);
  auto claims_json = JsonValue::parse(payload_bytes.begin(), payload_bytes.end(), nullptr, false);
  if (claims_json.is_discarded() || !claims_json.is_object()) {
    throw AnonSessionError(401, "malformed_jwt", "JWT payload is not valid base64url JSON");
  }

  bool aud_match = true;
  if (expected_audience_.has_value()) {
    aud_match = false;
    if (auto it = claims_json.find("aud"); it != claims_json.end()) {
      if (it->is_string()) {
        aud_match = (it->get<std::string>() == *expected_audience_);
      } else if (it->is_array()) {
        for (const auto& item : *it) {
          if (item.is_string() && item.get<std::string>() == *expected_audience_) {
            aud_match = true;
            break;
          }
        }
      }
    }
  }

  policy::JwtClaimsPolicyInput input;
  if (auto it = claims_json.find("exp"); it != claims_json.end() && it->is_number()) {
    input.exp = it->get<std::int64_t>();
  }
  if (auto it = claims_json.find("nbf"); it != claims_json.end() && it->is_number()) {
    input.nbf = it->get<std::int64_t>();
  }
  const auto iss_str = opt_json_string(claims_json, "iss");
  if (iss_str.has_value()) {
    input.iss = *iss_str;
  }
  const auto sub_str = opt_json_string(claims_json, "sub");
  if (sub_str.has_value()) {
    input.sub = *sub_str;
  }
  if (auto it = claims_json.find("anon"); it != claims_json.end() && it->is_boolean()) {
    input.anon = it->get<bool>();
  }
  input.aud_match = aud_match;

  policy::JwtClaimsPolicyConfig cfg;
  cfg.now_sec = opts.now_sec.value_or(current_unix_seconds());
  cfg.clock_tolerance_sec = clock_tolerance_seconds_;
  if (expected_issuer_.has_value()) {
    cfg.expected_issuer = *expected_issuer_;
  }
  cfg.require_audience = expected_audience_.has_value();
  cfg.require_anon = opts.require_anon;
  cfg.require_exp = opts.require_exp;

  const auto claims_check = policy::validate_jwt_claims_policy(input, cfg);
  if (!claims_check.ok) {
    throw AnonSessionError(
        401, claims_check.code, "JWT claim validation failed (" + claims_check.code + ")");
  }

  return claims_json;
}

AnonJwtClaims JwksVerifier::verify_anon_token(
    std::string_view token,
    std::optional<std::int64_t> now_sec) {
  VerifyJwtOptions opts;
  opts.require_anon = true;
  opts.require_exp = true;
  opts.now_sec = now_sec;

  const JsonObject claims_json = verify_claims(token, opts);
  return parse_anon_jwt_claims(claims_json);
}

}  // namespace anonsession
