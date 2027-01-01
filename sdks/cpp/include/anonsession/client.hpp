/// @file client.hpp
/// @brief Thread-safe AnonSession client for CLIs, desktop apps, workers, and autonomous agents.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

#include "anonsession/http.hpp"
#include "anonsession/types.hpp"

namespace anonsession {

/// @brief Thread-safe persistence adapter for opaque refresh tokens in bearer transport mode.
class TokenStorage {
 public:
  /// @brief Virtual destructor.
  virtual ~TokenStorage() = default;

  /// @brief Reads a stored token by key.
  /// @param key Storage key name.
  /// @return Stored value if present, or std::nullopt when absent.
  [[nodiscard]] virtual std::optional<std::string> get_item(const std::string& key) = 0;

  /// @brief Persists a token value under `key`.
  /// @param key Storage key name.
  /// @param value Value to persist.
  virtual void set_item(const std::string& key, const std::string& value) = 0;

  /// @brief Deletes any stored token under `key`.
  /// @param key Storage key name.
  virtual void remove_item(const std::string& key) = 0;
};

/// @brief Default thread-safe in-memory `TokenStorage` implementation.
class MemoryStorage final : public TokenStorage {
 public:
  /// @brief Reads a stored value by key.
  /// @param key Storage key name.
  /// @return Stored value if present, or std::nullopt when absent.
  [[nodiscard]] std::optional<std::string> get_item(const std::string& key) override;

  /// @brief Persists a value under `key`.
  /// @param key Storage key name.
  /// @param value Value to persist.
  void set_item(const std::string& key, const std::string& value) override;

  /// @brief Removes any stored value under `key`.
  /// @param key Storage key name.
  void remove_item(const std::string& key) override;

 private:
  mutable std::mutex mutex_;
  std::map<std::string, std::string> values_;
};

/// @brief Configuration options for `AnonSessionClient`.
struct ClientOptions {
  /// @brief AnonSession API base URL (default: `"https://api.anonsession.com"`).
  std::string base_url = std::string(kDefaultBaseUrl);
  /// @brief Project publishable key (`pk_...`).
  std::string publishable_key;
  /// @brief Refresh-token transport mode (default: `SessionTransport::Bearer`).
  SessionTransport transport = SessionTransport::Bearer;
  /// @brief Optional token persistence backend for bearer mode (defaults to `MemoryStorage`).
  std::shared_ptr<TokenStorage> storage;
  /// @brief Storage key name for the opaque refresh token (default: `"anonsession.refresh_token"`).
  std::string storage_key = "anonsession.refresh_token";
  /// @brief Refresh access tokens this many seconds before expiry (default: 45).
  std::int64_t refresh_leeway_seconds = 45;
  /// @brief Optional Cloudflare Turnstile token provider callback.
  std::function<std::optional<std::string>()> get_turnstile_token;
  /// @brief Automatically fetch and solve SHA-256 Proof-of-Work on `403 pow_required` or `403 challenge_required` (default: `true`).
  bool auto_pow = true;
  /// @brief Optional host-backend proxy URL that mints sessions server-side with `sk_...` and returns a `MintSessionResponse` JSON body.
  std::optional<std::string> mint_endpoint;
  /// @brief Optional custom HTTP transport (defaults to stateless `CurlHttpTransport`).
  std::shared_ptr<HttpTransport> http_transport;
  /// @brief Optional self-reported session type label (`"human"` or `"agent"`) sent on `POST /v1/sessions`.
  /// Display metadata only; not an authorization check.
  std::optional<SessionType> session_type;
};

/// @brief Active PKCE cross-context handoff returned by `AnonSessionClient::start_handoff`.
struct ActiveHandoff {
  /// @brief Handoff ticket identifier (`clm_...`).
  std::string handoff_id;
  /// @brief Short human-enterable claim code (`XXXX-YYYY`) for browser confirmation.
  std::string claim_code;
  /// @brief High-entropy client-side PKCE secret retained locally for polling.
  std::string handoff_secret;
  /// @brief Handoff expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
};

/// @brief Active anonymous session credentials returned by `AnonSessionClient::ensure_session`.
struct ActiveAnonSession {
  /// @brief Stable canonical principal identifier (`prn_...`).
  std::string principal_id;
  /// @brief Short-lived signed Bearer JWT.
  std::string access_token;
  /// @brief Access token expiry Unix timestamp in seconds.
  std::int64_t expires_at = 0;
};

/// @brief Options controlling `AnonSessionClient::wait_for_handoff`.
struct WaitForHandoffOptions {
  /// @brief Delay between poll requests in milliseconds (default: 1500).
  std::int64_t interval_ms = 1500;
  /// @brief Optional cancellation flag; when set to `true`, polling stops and returns std::nullopt.
  const std::atomic<bool>* cancel = nullptr;
};

/// @brief Thread-safe client for AnonSession supporting single-flight session acquisition,
/// generation-guarded credential updates, auto-PoW, cookie/bearer transports, and PKCE handoffs.
class AnonSessionClient {
 public:
  /// @brief Constructs a configured `AnonSessionClient`.
  /// @param opts Client connection, transport, storage, PoW, Turnstile, and proxy options.
  explicit AnonSessionClient(ClientOptions opts);

  /// @brief Returns the currently active or claimed canonical `prn_...` principal ID, if any.
  /// @return Optional principal ID string.
  [[nodiscard]] std::optional<std::string> principal_id() const;

  /// @brief Reports whether this client has transitioned to a terminal claimed state.
  /// @return `true` if claimed via handoff and not yet reset.
  [[nodiscard]] bool is_claimed() const;

  /// @brief Returns the completed `ClaimOutcome` if redeemed via handoff, otherwise std::nullopt.
  /// @return Optional `ClaimOutcome`.
  [[nodiscard]] std::optional<ClaimOutcome> claim_outcome() const;

  /// @brief Clears all local in-memory and persisted credentials (including terminal claimed state)
  /// and advances the session generation so in-flight operations cannot overwrite the reset state.
  void reset();

  /// @brief Requests a stateless SHA-256 Proof-of-Work challenge (`POST /v1/challenges/pow`).
  /// @return Signed PoW challenge, difficulty, algorithm, and expiry.
  /// @throws AnonSessionError When the API rejects the request.
  [[nodiscard]] PowChallengeResponse request_pow_challenge();

  /// @brief Loads an externally minted or refreshed session into the client.
  ///
  /// When switching to a different `principal_id` without a new `refresh_token` in bearer mode,
  /// any previously stored refresh token is removed so the old principal cannot overwrite the new one.
  ///
  /// @param principal_id Canonical principal ID (`prn_...`).
  /// @param access_token Short-lived Bearer access JWT.
  /// @param refresh_token Optional opaque refresh token (`asr_...`) for bearer transport.
  /// @param expires_at Access token expiry Unix timestamp in seconds.
  void hydrate(
      std::string principal_id,
      std::string access_token,
      std::optional<std::string> refresh_token,
      std::int64_t expires_at);

  /// @brief Ensures an active anonymous session exists, coalescing concurrent callers via single-flight
  /// locking and refreshing or minting as needed.
  ///
  /// Only falls through from refresh to mint on definitive `401` refresh-token authentication errors;
  /// transient `5xx`, `429`, and network errors are rethrown without replacing existing identities.
  ///
  /// @return Active principal ID, Bearer access token, and expiry timestamp.
  /// @throws AnonSessionError With status 409 (`session_already_claimed`) if claimed, or on refresh/mint failure.
  [[nodiscard]] ActiveAnonSession ensure_session();

  /// @brief Returns a valid short-lived Bearer JWT, coalescing concurrent refresh calls.
  /// @return Signed Bearer access JWT string.
  /// @throws AnonSessionError When claimed or when refreshing/minting fails.
  [[nodiscard]] std::string get_access_token();

  /// @brief Rotates the opaque refresh token and updates the cached Bearer JWT.
  /// @return Freshly rotated `RefreshSessionResponse`.
  /// @throws AnonSessionError With status 409 (`session_already_claimed`) if claimed, or on refresh failure.
  [[nodiscard]] RefreshSessionResponse refresh();

  /// @brief Revokes the active anonymous refresh-token family on the server and always clears local credentials.
  /// @throws AnonSessionError If the server revocation call fails (local credentials are still cleared).
  void revoke();

  /// @brief Starts a same-browser OAuth redirect upgrade intent bound to the current anonymous session.
  /// @return Redirect claim ticket and opaque OAuth `state` parameter.
  /// @throws AnonSessionError When session establishment or redirect creation fails.
  [[nodiscard]] RedirectClaimStarted start_redirect_upgrade();

  /// @brief Starts a PKCE cross-context handoff for CLIs, extensions, desktop apps, and autonomous agents.
  /// @return `ActiveHandoff` containing `handoff_id`, human `claim_code`, local `handoff_secret`, and `expires_at`.
  /// @throws AnonSessionError When session establishment, CSPRNG, or handoff creation fails.
  [[nodiscard]] ActiveHandoff start_handoff();

  /// @brief Polls a PKCE cross-context handoff using the locally retained `handoff_secret`.
  ///
  /// When `status == HandoffStatus::Redeemed` and the handoff still belongs to the active session generation,
  /// transitions this client into its terminal claimed state and clears anonymous credentials.
  ///
  /// @param handoff Active handoff previously returned by `start_handoff()`.
  /// @return Current handoff status and completed claim outcome if redeemed.
  /// @throws AnonSessionError On API or verification errors.
  [[nodiscard]] HandoffPollResponse poll_handoff(const ActiveHandoff& handoff);

  /// @brief Polls a PKCE handoff on a timer until redeemed, expired, or canceled.
  /// @param handoff Active handoff previously returned by `start_handoff()`.
  /// @param opts Optional polling interval and cancellation flag.
  /// @return Completed `ClaimOutcome` when redeemed, or std::nullopt when expired or canceled.
  /// @throws AnonSessionError When a poll request fails.
  [[nodiscard]] std::optional<ClaimOutcome> wait_for_handoff(
      const ActiveHandoff& handoff,
      const WaitForHandoffOptions& opts = {});

 private:
  struct InflightSession {
    std::mutex mutex;
    std::condition_variable cv;
    bool done = false;
    ActiveAnonSession session;
    std::exception_ptr error;
  };

  struct MintOutcome {
    MintSessionResponse session;
    SetCookieUpdate cookie_update;
  };

  struct GenerationCredentials {
    std::optional<std::string> refresh_token;
    std::optional<std::string> cookie_token;
  };

  [[nodiscard]] HttpHeaders build_cookie_headers(
      const std::optional<std::string>& cookie_token) const;
  void commit_if_current(
      std::uint64_t start_gen,
      const std::string& principal_id,
      const std::string& access_token,
      const std::optional<std::string>& refresh_token,
      std::int64_t expires_at,
      const SetCookieUpdate& cookie_update);
  GenerationCredentials snapshot_credentials_for_generation(std::uint64_t start_gen);
  MintOutcome mint_fresh_session(const std::optional<std::string>& cookie_token);
  ActiveAnonSession acquire_session(std::uint64_t start_gen);
  RefreshSessionResponse refresh_for_generation(std::uint64_t start_gen);

  AnonHttpClient http_;
  SessionTransport transport_;
  std::shared_ptr<TokenStorage> storage_;
  std::string storage_key_;
  std::int64_t refresh_leeway_seconds_;
  std::function<std::optional<std::string>()> get_turnstile_token_;
  bool auto_pow_;
  std::optional<std::string> mint_endpoint_;
  std::optional<SessionType> session_type_;

  mutable std::mutex mutex_;
  std::optional<std::string> principal_id_;
  std::optional<std::string> access_token_;
  std::int64_t expires_at_ = 0;
  std::optional<std::string> cookie_refresh_token_;
  bool claimed_ = false;
  std::optional<ClaimOutcome> claim_outcome_;
  std::uint64_t generation_ = 0;
  std::map<std::string, std::uint64_t> handoff_generations_;
  std::shared_ptr<InflightSession> inflight_;
};

}  // namespace anonsession
