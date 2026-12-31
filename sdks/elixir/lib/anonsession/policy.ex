defmodule AnonSession.Policy do
  @moduledoc """
  Pure security, JWT, webhook, Proof-of-Work, and session-lifecycle policy predicates
  shared across all AnonSession SDKs.
  """

  @allowed_signing_algs ["ES256", "ML-DSA-44", "ML-DSA-65", "RS256"]

  @definitive_refresh_codes [
    "missing_refresh_token",
    "invalid_refresh_token",
    "refresh_token_expired",
    "refresh_token_revoked",
    "refresh_token_reused",
    "principal_not_active"
  ]

  @type jwt_header_policy_result :: :ok | {:error, String.t()}
  @type jwt_claims_policy_result :: :ok | {:error, String.t()}
  @type session_kind :: :authenticated | :anonymous | :none

  @doc """
  Returns the allowlist of signing algorithms accepted by AnonSession JWKS verification.
  """
  @spec allowed_signing_algs() :: [String.t()]
  def allowed_signing_algs, do: @allowed_signing_algs

  @doc """
  Checks whether a JWT header `alg` is in AnonSession's allowlist, preventing
  algorithm-confusion attacks.
  """
  @spec allowed_signing_alg?(term()) :: boolean()
  def allowed_signing_alg?(alg) when is_binary(alg), do: alg in @allowed_signing_algs
  def allowed_signing_alg?(_), do: false

  @doc """
  Validates JWT header `alg` and `kid` presence, allowlist membership, and JWK
  algorithm agreement.
  """
  @spec validate_jwt_header_policy(
          String.t() | nil,
          String.t() | nil,
          String.t() | nil
        ) :: jwt_header_policy_result()
  def validate_jwt_header_policy(header_alg, header_kid, jwk_alg) do
    cond do
      not is_binary(header_alg) or header_alg == "" ->
        {:error, "missing_jwt_header"}

      not is_binary(header_kid) or header_kid == "" ->
        {:error, "missing_jwt_header"}

      not allowed_signing_alg?(header_alg) ->
        {:error, "disallowed_alg"}

      is_binary(jwk_alg) and jwk_alg != "" and jwk_alg != header_alg ->
        {:error, "alg_mismatch"}

      true ->
        :ok
    end
  end

  @doc """
  Evaluates decoded JWT claims against expiry, not-before, issuer, audience, subject,
  and anonymous-token rules.
  """
  @spec validate_jwt_claims_policy(map(), map()) :: jwt_claims_policy_result()
  def validate_jwt_claims_policy(claims, cfg) when is_map(claims) and is_map(cfg) do
    raw_tol = Map.get(cfg, :clock_tolerance_sec, 0)
    tolerance = if is_integer(raw_tol) and raw_tol > 0, do: raw_tol, else: 0
    now_sec = Map.get(cfg, :now_sec, 0)
    require_exp = Map.get(cfg, :require_exp, false) == true
    require_audience = Map.get(cfg, :require_audience, false) == true
    require_anon = Map.get(cfg, :require_anon, false) == true
    expected_issuer = Map.get(cfg, :expected_issuer)

    exp = Map.get(claims, :exp)
    nbf = Map.get(claims, :nbf)
    iss = Map.get(claims, :iss)
    aud_match = Map.get(claims, :aud_match, false) == true
    sub = Map.get(claims, :sub)
    anon = Map.get(claims, :anon)

    cond do
      require_exp and not is_number(exp) ->
        {:error, "missing_exp"}

      is_number(exp) and exp + tolerance < now_sec ->
        {:error, "token_expired"}

      is_number(nbf) and nbf - tolerance > now_sec ->
        {:error, "token_not_yet_valid"}

      is_binary(expected_issuer) and expected_issuer != "" and iss != expected_issuer ->
        {:error, "invalid_issuer"}

      require_audience and not aud_match ->
        {:error, "invalid_audience"}

      not is_binary(sub) or sub == "" ->
        {:error, "missing_subject"}

      require_anon and anon != true ->
        {:error, "not_anonymous"}

      true ->
        :ok
    end
  end

  @doc """
  Checks whether an `X-AnonSession-Signature` webhook timestamp falls within the
  allowed replay window.
  """
  @spec webhook_timestamp_valid?(integer(), integer(), integer()) :: boolean()
  def webhook_timestamp_valid?(timestamp, now_sec, tolerance_sec)
      when is_integer(timestamp) and is_integer(now_sec) and is_integer(tolerance_sec) do
    if timestamp <= 0 or tolerance_sec < 0 do
      false
    else
      now_sec - timestamp <= tolerance_sec and timestamp - now_sec <= tolerance_sec
    end
  end

  def webhook_timestamp_valid?(_timestamp, _now_sec, _tolerance_sec), do: false

  @doc """
  Counts the exact number of leading zero bits in a single unsigned byte (`0..255`).
  """
  @spec leading_zero_bits_byte(byte()) :: 0..8
  def leading_zero_bits_byte(0), do: 8
  def leading_zero_bits_byte(b) when b < 2, do: 7
  def leading_zero_bits_byte(b) when b < 4, do: 6
  def leading_zero_bits_byte(b) when b < 8, do: 5
  def leading_zero_bits_byte(b) when b < 16, do: 4
  def leading_zero_bits_byte(b) when b < 32, do: 3
  def leading_zero_bits_byte(b) when b < 64, do: 2
  def leading_zero_bits_byte(b) when b < 128, do: 1
  def leading_zero_bits_byte(_b), do: 0

  @doc """
  Counts the exact number of leading zero bits across the first four bytes of a
  SHA-256 digest.
  """
  @spec leading_zero_bits_4(byte(), byte(), byte(), byte()) :: 0..32
  def leading_zero_bits_4(b0, _b1, _b2, _b3) when b0 != 0 do
    leading_zero_bits_byte(b0)
  end

  def leading_zero_bits_4(0, b1, _b2, _b3) when b1 != 0 do
    8 + leading_zero_bits_byte(b1)
  end

  def leading_zero_bits_4(0, 0, b2, _b3) when b2 != 0 do
    16 + leading_zero_bits_byte(b2)
  end

  def leading_zero_bits_4(0, 0, 0, b3) do
    24 + leading_zero_bits_byte(b3)
  end

  @doc """
  Determines whether the client must refresh or mint a new Bearer access token
  before use.
  """
  @spec should_refresh_access_token?(boolean(), integer(), integer(), integer()) :: boolean()
  def should_refresh_access_token?(false, _expires_at, _now_sec, _leeway_sec), do: true

  def should_refresh_access_token?(true, expires_at, now_sec, leeway_sec) do
    safe_leeway = if leeway_sec < 0, do: 0, else: leeway_sec
    expires_at - safe_leeway <= now_sec
  end

  @doc """
  Determines whether `AnonSession.Client` should automatically fetch and solve a
  Proof-of-Work challenge after a rejected `POST /v1/sessions` attempt.
  """
  @spec should_retry_with_pow?(map()) :: boolean()
  def should_retry_with_pow?(ctx) when is_map(ctx) do
    auto_pow = Map.get(ctx, :auto_pow, false) == true
    has_turnstile = Map.get(ctx, :has_turnstile_token, false) == true
    status = Map.get(ctx, :status)
    code = Map.get(ctx, :error_code)

    auto_pow and
      not has_turnstile and
      status == 403 and
      code in ["pow_required", "challenge_required"]
  end

  @doc """
  Resolves unified session precedence so authenticated provider users never
  downgrade to anonymous sessions.
  """
  @spec select_session_kind(boolean(), boolean()) :: session_kind()
  def select_session_kind(true, _has_valid_anon_claims), do: :authenticated
  def select_session_kind(false, true), do: :anonymous
  def select_session_kind(false, false), do: :none

  @doc """
  Determines whether a refresh error definitively means the anonymous session is
  absent or dead and it is safe to mint a replacement identity (as opposed to
  transient 5xx, 429, or network failures).
  """
  @spec definitive_refresh_auth_error?(integer(), String.t() | nil) :: boolean()
  def definitive_refresh_auth_error?(401, code) when is_binary(code) do
    code in @definitive_refresh_codes
  end

  def definitive_refresh_auth_error?(_status, _code), do: false

  @doc """
  Checks whether the provider email may be forwarded as `verified_email` during
  deferred claim completion.
  """
  @spec can_send_verified_email?(String.t() | nil, boolean() | nil) :: boolean()
  def can_send_verified_email?(email, true) when is_binary(email) and email != "", do: true
  def can_send_verified_email?(_email, _email_verified), do: false

  @doc """
  Returns the provider email address for deferred-claim verification only when the
  provider verified ownership (`email_verified == true`).
  """
  @spec extract_verified_email(String.t() | nil, boolean() | nil) :: String.t() | nil
  def extract_verified_email(email, email_verified) do
    if can_send_verified_email?(email, email_verified), do: email, else: nil
  end

  @doc """
  Checks whether an identifier is an AnonSession canonical principal ID (`prn_...`).
  """
  @spec canonical_principal_id?(term()) :: boolean()
  def canonical_principal_id?(value) when is_binary(value) do
    byte_size(value) > 4 and String.starts_with?(value, "prn_")
  end

  def canonical_principal_id?(_), do: false

  @doc """
  Resolves the highest-precedence canonical principal ID for an authenticated
  provider user (`prn_` `external_id` > `resolved_link_id` > `provider_user_id`).
  """
  @spec resolve_authenticated_principal_id(
          String.t() | nil,
          String.t() | nil,
          String.t()
        ) :: String.t()
  def resolve_authenticated_principal_id(external_id, resolved_link_id, provider_user_id) do
    cond do
      canonical_principal_id?(external_id) ->
        external_id

      is_binary(resolved_link_id) and resolved_link_id != "" ->
        resolved_link_id

      true ->
        provider_user_id
    end
  end
end
