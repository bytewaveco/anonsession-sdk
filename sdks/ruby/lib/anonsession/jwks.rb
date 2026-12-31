# frozen_string_literal: true

require "json"
require "openssl"
require_relative "error"
require_relative "http"
require_relative "policy"
require_relative "types"

module AnonSession
  # Base64url encoding/decoding, unverified JWT routing peek, and low-level JWS signature
  # verification helpers for `ES256`, `RS256`, `ML-DSA-44`, and `ML-DSA-65`.
  module Jwks
    # ASN.1 DER SubjectPublicKeyInfo prefix for FIPS 204 ML-DSA-44 (OID 2.16.840.1.101.3.4.3.17, 1312-byte key).
    #
    # @return [String] Binary DER prefix bytes.
    ML_DSA_44_SPKI_PREFIX = [
      0x30, 0x82, 0x05, 0x32, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
      0x65, 0x03, 0x04, 0x03, 0x11, 0x03, 0x82, 0x05, 0x21, 0x00
    ].pack("C*").freeze

    # ASN.1 DER SubjectPublicKeyInfo prefix for FIPS 204 ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18, 1952-byte key).
    #
    # @return [String] Binary DER prefix bytes.
    ML_DSA_65_SPKI_PREFIX = [
      0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
      0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00
    ].pack("C*").freeze

    # Expected raw public key byte size for RFC 9964 `ML-DSA-44` (`kty: "AKP"`).
    #
    # @return [Integer]
    ML_DSA_44_PUB_BYTES = 1312

    # Expected raw public key byte size for RFC 9964 `ML-DSA-65` (`kty: "AKP"`).
    #
    # @return [Integer]
    ML_DSA_65_PUB_BYTES = 1952

    # Strict base64url character pattern (with optional trailing `=` padding).
    BASE64URL_PATTERN = /\A[A-Za-z0-9_-]*={0,2}\z/
    private_constant :BASE64URL_PATTERN

    module_function

    # Encodes raw bytes into an unpadded RFC 4648 base64url string.
    #
    # @param bytes [String] Raw binary or UTF-8 string bytes.
    # @return [String] Unpadded base64url-encoded string.
    def base64url_encode(bytes)
      [bytes.to_s].pack("m0").tr("+/", "-_").delete("=")
    end

    # Decodes an RFC 4648 base64url string (with or without padding) into binary bytes.
    #
    # @param input [String] Base64url-encoded string.
    # @return [String] Decoded binary string (`Encoding::BINARY`).
    # @raise [AnonSession::Error] With status `401` (`malformed_jwt`) when input is not valid base64url.
    def base64url_decode(input)
      unless input.is_a?(String) && BASE64URL_PATTERN.match?(input)
        raise Error.new(status: 401, code: "malformed_jwt", message: "Invalid base64url encoding")
      end

      unpadded = input.delete("=")
      if (unpadded.bytesize % 4) == 1
        raise Error.new(status: 401, code: "malformed_jwt", message: "Invalid base64url length")
      end

      standard = unpadded.tr("-_", "+/")
      rem = standard.bytesize % 4
      standard += ("=" * (4 - rem)) unless rem.zero?

      begin
        standard.unpack1("m0").b
      rescue ArgumentError
        raise Error.new(status: 401, code: "malformed_jwt", message: "Invalid base64url encoding")
      end
    end

    # Decodes a compact JWT's payload without verifying its signature strictly for pre-verification routing.
    #
    # Never trust returned values for authorization decisions; always verify cryptographically via
    # {JwksVerifier#verify} or {JwksVerifier#verify_anon_token}.
    #
    # @param token [String] Compact three-segment JWT string.
    # @return [UnverifiedJwtPeek, nil] Minimal routing fields, or `nil` when not a well-formed JWT.
    def peek_unverified_jwt_claims(token)
      return nil unless token.is_a?(String)

      parts = token.split(".", -1)
      return nil unless parts.length == 3 && !parts[1].empty?

      raw = JSON.parse(base64url_decode(parts[1]))
      return nil unless raw.is_a?(Hash)

      aud = if raw["aud"].is_a?(String)
              raw["aud"]
            elsif raw["aud"].is_a?(Array) && raw["aud"].all?(String)
              raw["aud"].freeze
            end

      anon = raw["anon"].is_a?(TrueClass) || raw["anon"].is_a?(FalseClass) ? raw["anon"] : nil
      UnverifiedJwtPeek.new(
        iss: raw["iss"].is_a?(String) ? raw["iss"] : nil,
        aud: aud,
        anon: anon
      )
    rescue Error, JSON::ParserError
      nil
    end

    # Verifies a JWS signature against a {JwkKey} for `ES256`, `RS256`, `ML-DSA-44`, or `ML-DSA-65`.
    #
    # Builds EC and RSA public keys via ASN.1 SubjectPublicKeyInfo (SPKI) DER so verification works
    # reliably on OpenSSL 3 (Ruby 3.1+) where `OpenSSL::PKey` instances are immutable.
    #
    # @param alg [String] Allowed JWT algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
    # @param jwk [JwkKey] Matched public key from the project's JWKS document.
    # @param signing_input [String] ASCII signing input (`"<header_b64>.<payload_b64>"`).
    # @param signature [String] Raw binary signature bytes decoded from the third JWT segment.
    # @return [Boolean] `true` if the cryptographic signature is valid.
    # @raise [AnonSession::Error] With status `501` (`pqc_runtime_unsupported`) for ML-DSA when the
    #   linked OpenSSL library does not natively support ML-DSA and no `verify_algorithm` override was given.
    def verify_signature_with_key(alg, jwk, signing_input, signature)
      case alg
      when "ES256"
        verify_es256(jwk, signing_input, signature)
      when "RS256"
        verify_rs256(jwk, signing_input, signature)
      when "ML-DSA-44"
        verify_mldsa(alg, jwk, signing_input, signature, ML_DSA_44_SPKI_PREFIX, ML_DSA_44_PUB_BYTES)
      when "ML-DSA-65"
        verify_mldsa(alg, jwk, signing_input, signature, ML_DSA_65_SPKI_PREFIX, ML_DSA_65_PUB_BYTES)
      else
        false
      end
    end

    # Verifies an ES256 (ECDSA P-256 + SHA-256) JWS signature using IEEE P1363 64-byte `(r || s)` -> ASN.1 DER.
    #
    # @api private
    def verify_es256(jwk, signing_input, signature)
      return false unless jwk.kty.empty? || jwk.kty == "EC"
      return false unless jwk.crv.nil? || jwk.crv.empty? || jwk.crv == "P-256"
      return false unless jwk.x.is_a?(String) && !jwk.x.empty? && jwk.y.is_a?(String) && !jwk.y.empty?
      return false unless signature.is_a?(String) && signature.bytesize == 64

      x_bytes = base64url_decode(jwk.x)
      y_bytes = base64url_decode(jwk.y)
      return false if x_bytes.empty? || x_bytes.bytesize > 32 || y_bytes.empty? || y_bytes.bytesize > 32

      x_padded = x_bytes.rjust(32, "\x00".b)
      y_padded = y_bytes.rjust(32, "\x00".b)
      uncompressed_point = "\x04".b + x_padded + y_padded

      spki_der = OpenSSL::ASN1::Sequence.new([
                                               OpenSSL::ASN1::Sequence.new([
                                                                             OpenSSL::ASN1::ObjectId.new("1.2.840.10045.2.1"),
                                                                             OpenSSL::ASN1::ObjectId.new("1.2.840.10045.3.1.7")
                                                                           ]),
                                               OpenSSL::ASN1::BitString.new(uncompressed_point)
                                             ]).to_der

      r_bn = OpenSSL::BN.new(signature.byteslice(0, 32), 2)
      s_bn = OpenSSL::BN.new(signature.byteslice(32, 32), 2)
      return false if r_bn <= 0 || s_bn <= 0

      der_sig = OpenSSL::ASN1::Sequence.new([
                                              OpenSSL::ASN1::Integer.new(r_bn),
                                              OpenSSL::ASN1::Integer.new(s_bn)
                                            ]).to_der

      pkey = OpenSSL::PKey.read(spki_der)
      pkey.verify(OpenSSL::Digest.new("SHA256"), der_sig, signing_input)
    rescue Error, OpenSSL::OpenSSLError
      false
    end

    # Verifies an RS256 (RSASSA-PKCS1-v1_5 + SHA-256) JWS signature using ASN.1 SPKI DER.
    #
    # @api private
    def verify_rs256(jwk, signing_input, signature)
      return false unless jwk.kty.empty? || jwk.kty == "RSA"
      return false unless jwk.n.is_a?(String) && !jwk.n.empty? && jwk.e.is_a?(String) && !jwk.e.empty?
      return false unless signature.is_a?(String) && !signature.empty?

      n_bytes = base64url_decode(jwk.n)
      e_bytes = base64url_decode(jwk.e)
      return false if n_bytes.empty? || e_bytes.empty?

      n_bn = OpenSSL::BN.new(n_bytes, 2)
      e_bn = OpenSSL::BN.new(e_bytes, 2)
      return false if n_bn <= 0 || e_bn < 2

      rsa_pub_der = OpenSSL::ASN1::Sequence.new([
                                                  OpenSSL::ASN1::Integer.new(n_bn),
                                                  OpenSSL::ASN1::Integer.new(e_bn)
                                                ]).to_der

      spki_der = OpenSSL::ASN1::Sequence.new([
                                               OpenSSL::ASN1::Sequence.new([
                                                                             OpenSSL::ASN1::ObjectId.new("1.2.840.113549.1.1.1"),
                                                                             OpenSSL::ASN1::Null.new(nil)
                                                                           ]),
                                               OpenSSL::ASN1::BitString.new(rsa_pub_der)
                                             ]).to_der

      pkey = OpenSSL::PKey.read(spki_der)
      pkey.verify(OpenSSL::Digest.new("SHA256"), signature, signing_input)
    rescue Error, OpenSSL::OpenSSLError
      false
    end

    # Verifies a Post-Quantum RFC 9964 ML-DSA-44 or ML-DSA-65 signature using native OpenSSL 3.5+.
    #
    # @api private
    def verify_mldsa(alg, jwk, signing_input, signature, spki_prefix, expected_pub_bytes)
      return false unless jwk.kty == "AKP"
      return false unless jwk.pub.is_a?(String) && !jwk.pub.empty?

      raw_pub = base64url_decode(jwk.pub)
      return false unless raw_pub.bytesize == expected_pub_bytes

      spki_der = spki_prefix + raw_pub
      begin
        pkey = OpenSSL::PKey.read(spki_der)
        pkey.verify(nil, signature, signing_input)
      rescue OpenSSL::OpenSSLError, TypeError, ArgumentError
        raise Error.new(
          status: 501,
          code: "pqc_runtime_unsupported",
          message: "Runtime does not natively support #{alg}; use OpenSSL 3.5+ or pass verify_algorithm"
        )
      end
    end
  end

  # Zero-hop local JWKS verifier supporting `ES256`, `RS256`, and RFC 9964 Post-Quantum
  # `ML-DSA-44` / `ML-DSA-65`.
  #
  # Caches keys in memory, coalesces concurrent fetches via `Mutex` + `ConditionVariable`,
  # joins active in-flight refreshes on concurrent `kid`-misses before checking cooldowns,
  # applies failure backoff while serving eligible stale keys during upstream outages,
  # and is safe for concurrent multi-threaded use.
  #
  # @example Creating a standalone JWKS verifier
  #   verifier = AnonSession::JwksVerifier.new(
  #     jwks_url: "https://api.anonsession.com/v1/projects/prj_123/.well-known/jwks.json",
  #     expected_issuer: "https://api.anonsession.com/v1/projects/prj_123",
  #     expected_audience: "prj_123"
  #   )
  #   claims = verifier.verify_anon_token(jwt_string)
  class JwksVerifier
    # Default in-memory JWKS cache TTL in milliseconds (5 minutes).
    #
    # @return [Integer]
    DEFAULT_CACHE_TTL_MS = 5 * 60 * 1000

    # Default maximum stale cache age in milliseconds (1 hour).
    #
    # @return [Integer]
    DEFAULT_MAX_STALE_MS = 60 * 60 * 1000

    # Default unknown-`kid` forced-refresh cooldown in milliseconds (30 seconds).
    #
    # @return [Integer]
    DEFAULT_KID_MISS_COOLDOWN_MS = 30 * 1000

    # Default upstream failure backoff in milliseconds while serving eligible stale keys (30 seconds).
    #
    # @return [Integer]
    DEFAULT_FAILURE_BACKOFF_MS = 30 * 1000

    # Default clock-skew leeway in seconds for `exp` / `nbf` validation (30 seconds).
    #
    # @return [Integer]
    DEFAULT_CLOCK_TOLERANCE_SECONDS = 30

    # Internal single-flight coordination record for JWKS refreshes.
    #
    # @api private
    class InflightRefresh
      attr_accessor :done, :error

      def initialize
        @done = false
        @error = nil
      end
    end
    private_constant :InflightRefresh

    # Creates a local {JwksVerifier} bound to a project's `/.well-known/jwks.json` endpoint.
    #
    # @param jwks_url [String] Project JWKS endpoint URL.
    # @param expected_issuer [String, nil] Optional required `iss` claim value.
    # @param expected_audience [String, nil] Optional required `aud` claim value (typically `prj_...`).
    # @param cache_ttl_ms [Integer] In-memory JWKS cache lifetime in milliseconds (default: `300_000`).
    # @param max_stale_ms [Integer] Maximum stale fallback age in milliseconds (default: `3_600_000`).
    # @param kid_miss_cooldown_ms [Integer] Cooldown between forced refetches on unknown `kid` in ms (default: `30_000`).
    # @param failure_backoff_ms [Integer] Backoff after failed upstream refresh while serving stale keys in ms (default: `30_000`).
    # @param clock_tolerance_seconds [Integer] Clock-skew tolerance in seconds for `exp`/`nbf` (default: `30`).
    # @param open_timeout [Numeric] HTTP open timeout in seconds (default: `10`).
    # @param read_timeout [Numeric] HTTP read timeout in seconds (default: `30`).
    # @param verify_algorithm [#call, nil] Optional custom verifier `->(alg, jwk, signing_input, signature)`.
    # @param http_client [HttpClient, nil] Optional isolated {HttpClient} instance (cookies never persisted).
    def initialize(
      jwks_url:,
      expected_issuer: nil,
      expected_audience: nil,
      cache_ttl_ms: DEFAULT_CACHE_TTL_MS,
      max_stale_ms: DEFAULT_MAX_STALE_MS,
      kid_miss_cooldown_ms: DEFAULT_KID_MISS_COOLDOWN_MS,
      failure_backoff_ms: DEFAULT_FAILURE_BACKOFF_MS,
      clock_tolerance_seconds: DEFAULT_CLOCK_TOLERANCE_SECONDS,
      open_timeout: DEFAULT_OPEN_TIMEOUT,
      read_timeout: DEFAULT_READ_TIMEOUT,
      verify_algorithm: nil,
      http_client: nil
    )
      @jwks_url = jwks_url.to_s
      @expected_issuer = expected_issuer
      @expected_audience = expected_audience
      @cache_ttl_ms = cache_ttl_ms.to_i
      @max_stale_ms = max_stale_ms.to_i
      @kid_miss_cooldown_ms = kid_miss_cooldown_ms.to_i
      @failure_backoff_ms = failure_backoff_ms.to_i
      @clock_tolerance_seconds = clock_tolerance_seconds.to_i
      @custom_verify = verify_algorithm
      @http = http_client || HttpClient.new(
        api_key: "",
        base_url: DEFAULT_BASE_URL,
        persist_cookies: false,
        open_timeout: open_timeout,
        read_timeout: read_timeout
      )

      @mutex = Mutex.new
      @cv = ConditionVariable.new
      @cached_keys = {}
      @cached_at_ms = nil
      @last_forced_refresh_ms = nil
      @last_failed_refresh_ms = nil
      @inflight = nil
    end

    # Fetches and replaces the cached JWKS key map from the endpoint, coalescing concurrent refreshes
    # into a single upstream request.
    #
    # @return [void]
    # @raise [AnonSession::Error] When the JWKS endpoint fails or returns invalid JSON.
    def refresh_keys
      flight = nil
      is_leader = false

      @mutex.synchronize do
        if @inflight
          flight = @inflight
        else
          flight = InflightRefresh.new
          @inflight = flight
          is_leader = true
        end
      end

      return run_reserved_refresh(flight) if is_leader

      wait_for_flight!(flight)
      nil
    end

    # Verifies a compact JWS/JWT signature and validates header, expiry, not-before, issuer,
    # audience, subject, and optional anonymous claims.
    #
    # @param token [String] Compact three-segment JWT string (`header.payload.signature`).
    # @param require_anon [Boolean] Require `anon == true` (or `kind == "anon"`).
    # @param require_exp [Boolean] Require a finite numeric `exp` claim.
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AnonJwtClaims] Verified and decoded JWT claims payload.
    # @raise [AnonSession::Error] When malformed, disallowed algorithm, unknown key, invalid signature,
    #   unsupported PQC runtime, or claim policy failure.
    def verify(token, require_anon: false, require_exp: false, now_sec: nil)
      raise Error.new(status: 401, code: "malformed_jwt", message: "JWT must be a string") unless token.is_a?(String)

      parts = token.split(".", -1)
      if parts.length != 3 || parts[0].empty? || parts[1].empty? || parts[2].empty?
        raise Error.new(status: 401, code: "malformed_jwt", message: "JWT must have 3 segments")
      end

      header = decode_json_segment(parts[0], "JWT header is not valid base64url JSON")
      header_alg = header["alg"]
      header_kid = header["kid"]

      pre_check = Policy.validate_jwt_header_policy(header_alg, header_kid, nil)
      unless pre_check.ok?
        raise Error.new(status: 401, code: pre_check.code, message: "Invalid JWT header (#{pre_check.code})")
      end

      jwk = get_key(header_kid)
      raise Error.new(status: 401, code: "unknown_kid", message: "Unknown signing key: #{header_kid}") unless jwk

      jwk_check = Policy.validate_jwt_header_policy(header_alg, header_kid, jwk.alg)
      raise Error.new(status: 401, code: jwk_check.code, message: "JWT alg does not match JWK alg") unless jwk_check.ok?

      signature = Jwks.base64url_decode(parts[2])
      signing_input = "#{parts[0]}.#{parts[1]}"

      valid = if @custom_verify
                @custom_verify.call(header_alg, jwk, signing_input, signature)
              else
                Jwks.verify_signature_with_key(header_alg, jwk, signing_input, signature)
              end

      raise Error.new(status: 401, code: "invalid_signature", message: "JWT signature verification failed") unless valid

      payload = decode_json_segment(parts[1], "JWT payload is not valid base64url JSON")
      validate_claims!(payload, require_anon: require_anon, require_exp: require_exp, now_sec: now_sec)
      AnonJwtClaims.from_hash(payload)
    end

    # Verifies a compact anonymous JWT enforcing `anon == true` (or `kind == "anon"`) and `exp`.
    #
    # @param token [String] Compact anonymous Bearer JWT string.
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [AnonJwtClaims] Verified anonymous JWT claims.
    # @raise [AnonSession::Error] When signature or claim validation fails.
    def verify_anon_token(token, now_sec: nil)
      verify(token, require_anon: true, require_exp: true, now_sec: now_sec)
    end

    private

    def monotonic_ms
      Process.clock_gettime(Process::CLOCK_MONOTONIC, :millisecond)
    end

    def decode_json_segment(segment, error_message)
      decoded = Jwks.base64url_decode(segment)
      parsed = JSON.parse(decoded)
      raise Error.new(status: 401, code: "malformed_jwt", message: error_message) unless parsed.is_a?(Hash)

      parsed
    rescue JSON::ParserError
      raise Error.new(status: 401, code: "malformed_jwt", message: error_message)
    end

    def validate_claims!(payload, require_anon:, require_exp:, now_sec:)
      aud_match = if @expected_audience && !@expected_audience.empty?
                    aud = payload["aud"]
                    if aud.is_a?(Array)
                      aud.include?(@expected_audience)
                    else
                      aud == @expected_audience
                    end
                  else
                    true
                  end

      claims_input = {
        exp: payload["exp"],
        nbf: payload["nbf"],
        iss: payload["iss"],
        aud_match: aud_match,
        sub: payload["sub"],
        pid: payload["pid"],
        anon: payload["anon"],
        kind: payload["kind"],
        jti: payload["jti"]
      }

      check = Policy.validate_jwt_claims_policy(
        claims_input,
        now_sec: now_sec.nil? ? Time.now.to_i : now_sec.to_i,
        clock_tolerance_sec: @clock_tolerance_seconds,
        expected_issuer: @expected_issuer,
        require_audience: !@expected_audience.nil? && !@expected_audience.empty?,
        require_anon: require_anon,
        require_exp: require_exp
      )

      return if check.ok?

      raise Error.new(status: 401, code: check.code, message: "JWT claim validation failed (#{check.code})")
    end

    def fetch_keys
      res = @http.get_raw(@jwks_url)
      status = res[:status]
      if status < 200 || status >= 300
        raise Error.new(
          status: status,
          code: "jwks_fetch_failed",
          message: "JWKS fetch failed (#{status})"
        )
      end

      begin
        parsed = JSON.parse(res[:body])
      rescue JSON::ParserError => e
        raise Error.new(
          status: 502,
          code: "jwks_fetch_failed",
          message: "JWKS JSON parse failed: #{e.message}"
        )
      end

      unless parsed.is_a?(Hash)
        raise Error.new(
          status: 502,
          code: "jwks_fetch_failed",
          message: "JWKS document must be a JSON object"
        )
      end

      doc = JwksDocument.from_hash(parsed)
      next_keys = {}
      Array(doc.keys).each do |key|
        next_keys[key.kid] = key if key.kid && !key.kid.empty?
      end
      next_keys
    end

    def run_reserved_refresh(flight)
      keys = fetch_keys
      @mutex.synchronize do
        @cached_keys = keys
        @cached_at_ms = monotonic_ms
        @last_failed_refresh_ms = nil
        flight.done = true
        @inflight = nil if @inflight.equal?(flight)
        @cv.broadcast
      end
      nil
    rescue StandardError => e
      @mutex.synchronize do
        @last_failed_refresh_ms = monotonic_ms
        flight.error = e
        flight.done = true
        @inflight = nil if @inflight.equal?(flight)
        @cv.broadcast
      end
      raise
    end

    def wait_for_flight!(flight)
      @mutex.synchronize do
        @cv.wait(@mutex) until flight.done
      end
      raise flight.error if flight.error

      nil
    end

    def in_failure_backoff_locked?(now)
      has_keys = !@cached_keys.empty?
      return false unless has_keys && !@cached_at_ms.nil?

      age_ms = now - @cached_at_ms
      stale_eligible = Policy.stale_cache_eligible?(
        has_keys: has_keys,
        age_ms: age_ms,
        max_stale_ms: @max_stale_ms
      )
      stale_eligible &&
        !@last_failed_refresh_ms.nil? &&
        @failure_backoff_ms.positive? &&
        (now - @last_failed_refresh_ms) < @failure_backoff_ms
    end

    def get_key(kid)
      ttl_flight = nil
      is_ttl_leader = false

      @mutex.synchronize do
        now = monotonic_ms
        has_keys = !@cached_keys.empty?
        age_ms = @cached_at_ms ? (now - @cached_at_ms) : Float::INFINITY
        stale = @cached_at_ms.nil? || age_ms > @cache_ttl_ms
        in_failure_backoff = in_failure_backoff_locked?(now)

        return @cached_keys[kid] if has_keys && (!stale || in_failure_backoff) && @cached_keys.key?(kid)

        if (!has_keys || stale) && !in_failure_backoff
          if @inflight
            ttl_flight = @inflight
          else
            ttl_flight = InflightRefresh.new
            @inflight = ttl_flight
            is_ttl_leader = true
          end
        end
      end

      if ttl_flight
        begin
          if is_ttl_leader
            run_reserved_refresh(ttl_flight)
          else
            wait_for_flight!(ttl_flight)
          end
        rescue StandardError => e
          eligible = @mutex.synchronize do
            age = @cached_at_ms ? (monotonic_ms - @cached_at_ms) : Float::INFINITY
            Policy.stale_cache_eligible?(
              has_keys: !@cached_keys.empty?,
              age_ms: age,
              max_stale_ms: @max_stale_ms
            )
          end
          raise e unless eligible
        end
      end

      # Atomically join any active refresh OR reserve a new forced refresh together with
      # @last_forced_refresh_ms under the same mutex acquisition so concurrent callers verifying
      # a newly rotated kid never hit cooldown without an in-flight refresh to join.
      join_flight = nil
      forced_flight = nil
      @mutex.synchronize do
        return @cached_keys[kid] if @cached_keys.key?(kid)

        if @inflight
          join_flight = @inflight
        else
          now = monotonic_ms
          return nil if in_failure_backoff_locked?(now)

          if Policy.kid_miss_cooldown_elapsed?(
            last_forced_refresh_ms: @last_forced_refresh_ms,
            now_ms: now,
            cooldown_ms: @kid_miss_cooldown_ms
          )
            @last_forced_refresh_ms = now
            forced_flight = InflightRefresh.new
            @inflight = forced_flight
          end
        end
      end

      if join_flight
        @mutex.synchronize do
          @cv.wait(@mutex) until join_flight.done
          return @cached_keys[kid]
        end
      end

      if forced_flight
        begin
          run_reserved_refresh(forced_flight)
        rescue StandardError
          return nil
        end
        return @mutex.synchronize { @cached_keys[kid] }
      end

      nil
    end
  end
end
