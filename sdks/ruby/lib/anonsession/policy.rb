# frozen_string_literal: true

module AnonSession
  # Pure policy predicates governing JWT validation, JWKS caching, cookie forwarding,
  # refresh fallbacks, Proof-of-Work retries, canonical principal resolution, and webhooks.
  #
  # Every method in this module is pure and side-effect free so protocol invariants match
  # the canonical TypeScript (`sdks/typescript/src/policy.ts`) and Go (`sdks/go/policy.go`) SDKs.
  module Policy
    # Signing algorithms accepted by AnonSession JWKS verification.
    #
    # @return [Array<String>]
    ALLOWED_SIGNING_ALGS = %w[ES256 RS256 ML-DSA-44 ML-DSA-65].freeze

    # Definitive `401` refresh-token authentication failure codes where minting a replacement
    # anonymous identity is safe.
    #
    # @return [Array<String>]
    DEFINITIVE_REFRESH_ERROR_CODES = %w[
      missing_refresh_token
      invalid_refresh_token
      refresh_token_expired
      refresh_token_revoked
      refresh_token_reused
      principal_not_active
    ].freeze

    # Principal lifecycle states that are terminal for an anonymous client.
    #
    # @return [Array<String>]
    TERMINAL_CLIENT_STATES = %w[claimed merged expired revoked].freeze

    # Result of validating a JWT header against allowed algorithms and the matched JWK.
    #
    # @!attribute [r] ok
    #   @return [Boolean] `true` when header validation succeeded.
    # @!attribute [r] code
    #   @return [String, nil] Exact rejection code (`"missing_jwt_header"`, `"disallowed_alg"`, `"alg_mismatch"`).
    JwtHeaderPolicyResult = Struct.new(:ok, :code, keyword_init: true) do
      include ImmutableValue

      # @return [Boolean]
      def ok?
        ok == true
      end
    end

    # Result of validating decoded JWT claims against expiry, not-before, issuer, audience, subject, and anon rules.
    #
    # @!attribute [r] ok
    #   @return [Boolean] `true` when all claim policy checks succeeded.
    # @!attribute [r] code
    #   @return [String, nil] Machine-readable rejection code for the first failing check.
    JwtClaimsPolicyResult = Struct.new(:ok, :code, keyword_init: true) do
      include ImmutableValue

      # @return [Boolean]
      def ok?
        ok == true
      end
    end

    module_function

    # Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing
    # algorithm-confusion attacks such as `none`, `HS256`, or `EdDSA`.
    #
    # @param alg [String, nil] Algorithm identifier from the decoded JWT header.
    # @return [Boolean] `true` only for `"ES256"`, `"RS256"`, `"ML-DSA-44"`, or `"ML-DSA-65"`.
    # @example
    #   AnonSession::Policy.allowed_jwt_algorithm?("ES256") #=> true
    #   AnonSession::Policy.allowed_jwt_algorithm?("HS256") #=> false
    def allowed_jwt_algorithm?(alg)
      alg.is_a?(String) && ALLOWED_SIGNING_ALGS.include?(alg)
    end

    # Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK algorithm agreement.
    #
    # @param header_alg [String, nil] `alg` field from the decoded JWT header.
    # @param header_kid [String, nil] `kid` field from the decoded JWT header.
    # @param jwk_alg [String, nil] Optional `alg` declared on the matched JWK entry.
    # @return [JwtHeaderPolicyResult] Policy check result with exact rejection code on failure.
    def validate_jwt_header_policy(header_alg, header_kid, jwk_alg = nil)
      if !header_alg.is_a?(String) || header_alg.empty? || !header_kid.is_a?(String) || header_kid.empty?
        return JwtHeaderPolicyResult.new(ok: false, code: "missing_jwt_header")
      end

      return JwtHeaderPolicyResult.new(ok: false, code: "disallowed_alg") unless allowed_jwt_algorithm?(header_alg)

      if jwk_alg.is_a?(String) && !jwk_alg.empty? && jwk_alg != header_alg
        return JwtHeaderPolicyResult.new(ok: false, code: "alg_mismatch")
      end

      JwtHeaderPolicyResult.new(ok: true, code: nil)
    end

    # Checks whether a matched JWKS key should be accepted for a JWT header (`alg`, `kid`, and JWK `alg` agreement).
    #
    # @param header_alg [String, nil] `alg` field from the JWT header.
    # @param header_kid [String, nil] `kid` field from the JWT header.
    # @param jwk_alg [String, nil] Optional `alg` declared on the matched JWK.
    # @return [Boolean] `true` when header and JWK algorithm policy checks pass.
    def should_accept_jwks_key?(header_alg, header_kid, jwk_alg = nil)
      validate_jwt_header_policy(header_alg, header_kid, jwk_alg).ok?
    end

    # Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject, and anonymous-token rules.
    #
    # @param claims [Hash] Normalized claims hash (`exp`, `nbf`, `iss`, `aud_match`, `sub`, `pid`, `anon`, `kind`, `jti`).
    # @param now_sec [Integer] Current wall-clock Unix timestamp in seconds.
    # @param clock_tolerance_sec [Integer] Allowed clock-skew leeway in seconds (negative values clamp to `0`).
    # @param expected_issuer [String, nil] Optional required issuer string.
    # @param require_audience [Boolean] Whether `aud_match` must be `true`.
    # @param require_anon [Boolean] Whether the token must represent an anonymous session (`anon == true` / `kind == "anon"`).
    # @param require_exp [Boolean] Whether a finite numeric `exp` claim is required.
    # @return [JwtClaimsPolicyResult] Policy check result with exact rejection code on failure.
    def validate_jwt_claims_policy(
      claims,
      now_sec:,
      clock_tolerance_sec: 30,
      expected_issuer: nil,
      require_audience: false,
      require_anon: false,
      require_exp: false
    )
      tolerance = clock_tolerance_sec.to_i
      tolerance = 0 if tolerance.negative?

      exp = claims[:exp]
      nbf = claims[:nbf]
      iss = claims[:iss]
      aud_match = claims[:aud_match] == true
      sub = claims[:sub]
      pid = claims[:pid]
      anon = claims[:anon]
      kind = claims[:kind]
      jti = claims[:jti]

      return JwtClaimsPolicyResult.new(ok: false, code: "missing_exp") if require_exp && exp.nil?

      if !exp.nil? && (!exp.is_a?(Numeric) || exp + tolerance < now_sec)
        return JwtClaimsPolicyResult.new(ok: false, code: "token_expired")
      end

      if !nbf.nil? && (!nbf.is_a?(Numeric) || nbf - tolerance > now_sec)
        return JwtClaimsPolicyResult.new(ok: false, code: "token_not_yet_valid")
      end

      if !expected_issuer.nil? && !expected_issuer.empty? && iss != expected_issuer
        return JwtClaimsPolicyResult.new(ok: false, code: "invalid_issuer")
      end

      return JwtClaimsPolicyResult.new(ok: false, code: "invalid_audience") if require_audience && !aud_match

      return JwtClaimsPolicyResult.new(ok: false, code: "missing_subject") if !sub.is_a?(String) || sub.empty?

      if !pid.nil? && (!pid.is_a?(String) || pid.empty?)
        return JwtClaimsPolicyResult.new(ok: false, code: "missing_subject")
      end

      if !jti.nil? && (!jti.is_a?(String) || jti.empty?)
        return JwtClaimsPolicyResult.new(ok: false, code: "invalid_jti")
      end

      if require_anon
        has_kind = !kind.nil?
        is_anon_token = if has_kind
                          kind == "anon" && anon != false
                        else
                          anon == true
                        end
        return JwtClaimsPolicyResult.new(ok: false, code: "not_anonymous") unless is_anon_token
      end

      JwtClaimsPolicyResult.new(ok: true, code: nil)
    end

    # Determines whether the client must refresh or mint a new Bearer access token before use.
    #
    # @param has_token [Boolean] `true` when an in-memory access token and principal ID are currently cached.
    # @param expires_at [Integer] Cached access token expiration Unix timestamp in seconds.
    # @param now_sec [Integer] Current wall-clock Unix timestamp in seconds.
    # @param leeway_sec [Integer] Early-refresh buffer in seconds (negative values clamp to `0`).
    # @return [Boolean] `true` when the client must refresh or mint a fresh session.
    def should_attempt_session_refresh?(has_token:, expires_at:, now_sec:, leeway_sec: 45)
      return true unless has_token

      safe_leeway = [leeway_sec, 0].max
      expires_at - safe_leeway <= now_sec
    end

    # Determines whether a refresh error definitively means the anonymous session is absent or dead
    # and it is safe to mint a replacement identity (as opposed to transient `5xx`, `429`, or network errors).
    #
    # @param status [Integer] HTTP status code returned by `POST /v1/sessions/refresh`.
    # @param code [String, nil] Machine-readable AnonSession error code.
    # @return [Boolean] `true` only on definitive `401` refresh-token authentication failures.
    def definitive_refresh_failure?(status, code)
      status == 401 && code.is_a?(String) && DEFINITIVE_REFRESH_ERROR_CODES.include?(code)
    end

    # Checks whether an incoming cookie name is permitted to be extracted/forwarded to AnonSession.
    #
    # Only `as_refresh` is ever extracted so unrelated application session cookies are never leaked.
    #
    # @param cookie_name [String, nil] Cookie name to evaluate.
    # @return [Boolean] `true` only when `cookie_name == "as_refresh"`.
    def safe_cookie_forward?(cookie_name)
      cookie_name == "as_refresh"
    end

    # Checks whether cached JWKS keys may still be served as stale fallback during an upstream outage.
    #
    # @param has_keys [Boolean] `true` when at least one key is present in the JWKS cache.
    # @param age_ms [Numeric] Age of the cached JWKS document in milliseconds.
    # @param max_stale_ms [Numeric] Maximum allowed stale age in milliseconds.
    # @return [Boolean] `true` when cached keys exist and `0 <= age_ms <= max_stale_ms`.
    def stale_cache_eligible?(has_keys:, age_ms:, max_stale_ms:)
      return false unless has_keys
      return false if age_ms.nil? || max_stale_ms.nil? || age_ms.negative? || max_stale_ms.negative?

      age_ms <= max_stale_ms
    end

    # Checks whether the unknown-`kid` forced-refresh cooldown window has elapsed.
    #
    # @param last_forced_refresh_ms [Numeric, nil] Monotonic timestamp (ms) of the last forced refresh, or `nil`.
    # @param now_ms [Numeric] Current monotonic timestamp in milliseconds.
    # @param cooldown_ms [Numeric] Minimum cooldown between forced refetches in milliseconds.
    # @return [Boolean] `true` when a forced JWKS refetch is permitted.
    def kid_miss_cooldown_elapsed?(last_forced_refresh_ms:, now_ms:, cooldown_ms:)
      return true if last_forced_refresh_ms.nil? || last_forced_refresh_ms <= 0
      return true if cooldown_ms <= 0

      (now_ms - last_forced_refresh_ms) >= cooldown_ms
    end

    # Checks whether a value is an AnonSession canonical principal identifier (`prn_...`).
    #
    # @param value [String, nil] Candidate identifier string.
    # @return [Boolean] `true` when `value` starts with `"prn_"` and has characters after the prefix.
    def canonical_principal_id?(value)
      value.is_a?(String) && value.length > 4 && value.start_with?("prn_")
    end

    # Resolves the highest-precedence canonical user/principal identifier for an authenticated user.
    #
    # Only accepts `external_id` when it carries an AnonSession `prn_...` identifier so unrelated
    # pre-existing customer `external_id` values never shadow a linked AnonSession principal.
    #
    # @param external_id [String, nil] Principal ID read from the provider's `external_id` field, if present.
    # @param resolved_link_id [String, nil] Principal ID resolved from AnonSession `provider_links`, if found.
    # @param provider_user_id [String] Fallback upstream provider user identifier.
    # @return [String] Highest-precedence canonical identifier (`prn_` `external_id` > `resolved_link_id` > `provider_user_id`).
    def select_canonical_user_id(external_id, resolved_link_id, provider_user_id)
      return external_id if canonical_principal_id?(external_id)
      return resolved_link_id if resolved_link_id.is_a?(String) && !resolved_link_id.empty?

      provider_user_id
    end

    # Checks whether the server must query `/v1/principals/resolve` for an authenticated user.
    #
    # Returns `false` when `external_id` already carries a canonical `prn_...` identifier.
    #
    # @param external_id [String, nil] Candidate `external_id` from the auth provider.
    # @return [Boolean] `true` when `/v1/principals/resolve` should be called.
    def should_resolve_provider_link?(external_id)
      !canonical_principal_id?(external_id)
    end

    # Checks whether an auth provider email address may be sent as `verified_email` on a deferred claim.
    #
    # @param email [String, nil] Email address returned by the auth provider.
    # @param email_verified [Boolean, nil] Provider's `email_verified` flag.
    # @return [Boolean] `true` only when `email_verified == true` and `email` is non-empty.
    def can_send_verified_email?(email, email_verified)
      email_verified == true && email.is_a?(String) && !email.empty?
    end

    # Returns the provider email address for deferred-claim verification only when verified.
    #
    # @param email [String, nil] Email address returned by the auth provider.
    # @param email_verified [Boolean, nil] Provider's `email_verified` flag.
    # @return [String, nil] Verified email string or `nil`.
    def extract_verified_email(email, email_verified)
      can_send_verified_email?(email, email_verified) ? email : nil
    end

    # Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the allowed replay window.
    #
    # @param timestamp [Integer] Unix timestamp (seconds) parsed from the `t=` signature parameter.
    # @param now_sec [Integer] Current wall-clock Unix timestamp in seconds.
    # @param tolerance_sec [Integer] Maximum permitted clock drift in seconds (must be non-negative).
    # @return [Boolean] `true` if `timestamp > 0`, `tolerance_sec >= 0`, and `|now_sec - timestamp| <= tolerance_sec`.
    def webhook_timestamp_fresh?(timestamp, now_sec, tolerance_sec = 300)
      return false unless timestamp.is_a?(Integer) && now_sec.is_a?(Integer) && tolerance_sec.is_a?(Integer)
      return false if timestamp <= 0 || tolerance_sec.negative?

      (now_sec - timestamp) <= tolerance_sec && (timestamp - now_sec) <= tolerance_sec
    end

    # Checks whether an anonymous client has transitioned into a terminal state where anonymous
    # session minting/refreshing must not silently continue until `reset` is called explicitly.
    #
    # @param state_or_claimed [Boolean, String, Symbol, nil] Boolean `claimed` flag or principal status.
    # @return [Boolean] `true` when claimed or in a terminal lifecycle state (`claimed`, `merged`, `expired`, `revoked`).
    def terminal_client_state?(state_or_claimed)
      return true if state_or_claimed == true
      return false if state_or_claimed.nil? || state_or_claimed == false

      TERMINAL_CLIENT_STATES.include?(state_or_claimed.to_s)
    end

    # Counts the exact number of leading zero bits in a single unsigned byte (`0..255`).
    #
    # @param byte [Integer] Unsigned byte value (`0..255`).
    # @return [Integer] Leading zero bit count (`0..8`).
    def leading_zero_bits_byte(byte)
      return 8 if byte.zero?
      return 7 if byte < 2
      return 6 if byte < 4
      return 5 if byte < 8
      return 4 if byte < 16
      return 3 if byte < 32
      return 2 if byte < 64
      return 1 if byte < 128

      0
    end

    # Counts the exact number of leading zero bits across the first four bytes of a SHA-256 digest.
    #
    # @param b0 [Integer] First digest byte (`0..255`).
    # @param b1 [Integer] Second digest byte (`0..255`).
    # @param b2 [Integer] Third digest byte (`0..255`).
    # @param b3 [Integer] Fourth digest byte (`0..255`).
    # @return [Integer] Total leading zero bits across the 32-bit prefix (`0..32`).
    def leading_zero_bits_4(b0, b1, b2, b3)
      return leading_zero_bits_byte(b0) unless b0.zero?
      return 8 + leading_zero_bits_byte(b1) unless b1.zero?
      return 16 + leading_zero_bits_byte(b2) unless b2.zero?

      24 + leading_zero_bits_byte(b3)
    end

    # Determines whether {Client} should automatically fetch and solve a Proof-of-Work challenge.
    #
    # @param auto_pow [Boolean] Whether automatic PoW solving is enabled on the client.
    # @param has_turnstile_token [Boolean] Whether the caller already supplied a Turnstile token.
    # @param status [Integer] HTTP status code returned by `POST /v1/sessions`.
    # @param error_code [String] Machine-readable error code from the rejected mint response.
    # @return [Boolean] `true` only on `403 pow_required` or `403 challenge_required` when eligible.
    def should_retry_with_pow?(auto_pow:, has_turnstile_token:, status:, error_code:)
      auto_pow == true &&
        !has_turnstile_token &&
        status == 403 &&
        %w[pow_required challenge_required].include?(error_code)
    end

    # Resolves unified session precedence so authenticated provider users never downgrade to anonymous.
    #
    # @param has_provider_user [Boolean] `true` when the upstream auth provider verified a user session.
    # @param has_valid_anon_claims [Boolean] `true` when a valid anonymous Bearer JWT was verified locally.
    # @return [String] `"authenticated"`, `"anonymous"`, or `"none"`.
    def select_session_kind(has_provider_user:, has_valid_anon_claims:)
      return "authenticated" if has_provider_user
      return "anonymous" if has_valid_anon_claims

      "none"
    end
  end
end
