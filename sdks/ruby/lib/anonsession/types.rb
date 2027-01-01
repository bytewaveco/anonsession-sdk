# frozen_string_literal: true

module AnonSession
  # Signing algorithms accepted by AnonSession JWKS verification and key rotation.
  #
  # @return [Array<String>]
  SIGNING_ALGS = %w[ES256 RS256 ML-DSA-44 ML-DSA-65].freeze

  # Refresh token transport modes supported by anonymous sessions.
  #
  # - `"bearer"`: returns the opaque refresh token in JSON for CLIs, extensions, mobile apps, and agents.
  # - `"cookie"`: stores the opaque refresh token exclusively in an `HttpOnly` `as_refresh` cookie.
  #
  # @return [Array<String>]
  SESSION_TRANSPORTS = %w[bearer cookie].freeze

  # Self-reported or inferred session type labels (`"human"` or `"agent"`).
  #
  # @return [Array<String>]
  SESSION_TYPES = %w[human agent].freeze

  # Per-project abuse-protection policies enforced on public (`pk_...`) `POST /v1/sessions` requests.
  #
  # @return [Array<String>]
  ABUSE_MODES = %w[none adaptive turnstile pow challenge].freeze

  # Account-upgrade claim ceremony modes supported by `POST /v1/claims/complete`.
  #
  # @return [Array<String>]
  CLAIM_MODES = %w[redirect embedded handoff deferred].freeze

  # Lifecycle states of an AnonSession principal (`prn_...`).
  #
  # @return [Array<String>]
  PRINCIPAL_STATUSES = %w[active claimed merged expired revoked].freeze

  # Webhook event types delivered in the `X-AnonSession-Event` header.
  #
  # @return [Array<String>]
  WEBHOOK_EVENT_TYPES = %w[principal.promoted principal.merged principal.expired].freeze

  # Internal helper mixin for immutable value structs that freeze on initialization.
  #
  # @api private
  module ImmutableValue
    # Freezes the newly created value object immediately after initialization.
    def initialize(**kwargs)
      super
      freeze
    end
  end

  # Stateless SHA-256 Proof-of-Work challenge returned by `POST /v1/challenges/pow`.
  #
  # @!attribute [r] challenge
  #   @return [String] HMAC-signed challenge string bound to project, difficulty, and expiry.
  # @!attribute [r] difficulty
  #   @return [Integer] Required number of leading zero bits in `SHA-256("<challenge>:<nonce>")`.
  # @!attribute [r] algorithm
  #   @return [String] Proof-of-Work algorithm identifier (`"sha256-leading-zero-bits"`).
  # @!attribute [r] expires_at
  #   @return [Integer] Unix timestamp (seconds) after which this challenge expires.
  PowChallengeResponse = Struct.new(:challenge, :difficulty, :algorithm, :expires_at, keyword_init: true) do
    include ImmutableValue

    # Builds a {PowChallengeResponse} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [PowChallengeResponse]
    def self.from_hash(data)
      new(
        challenge: data["challenge"].to_s,
        difficulty: data["difficulty"].to_i,
        algorithm: (data["algorithm"] || "sha256-leading-zero-bits").to_s,
        expires_at: data["expires_at"].to_i
      )
    end
  end

  # Signed claims embedded inside an AnonSession anonymous access JWT.
  #
  # @!attribute [r] iss
  #   @return [String, nil] Project issuer URL (`https://<host>/v1/projects/<project_id>`).
  # @!attribute [r] sub
  #   @return [String] Stable canonical principal identifier (`prn_...`).
  # @!attribute [r] aud
  #   @return [String, Array<String>, nil] Target project identifier (`prj_...`).
  # @!attribute [r] iat
  #   @return [Integer, nil] Issued-at Unix timestamp in seconds.
  # @!attribute [r] exp
  #   @return [Integer, nil] Expiration Unix timestamp in seconds.
  # @!attribute [r] nbf
  #   @return [Integer, nil] Optional not-before Unix timestamp in seconds.
  # @!attribute [r] jti
  #   @return [String, nil] Unique JWT identifier (`tok_...`).
  # @!attribute [r] anon
  #   @return [Boolean] Discriminator marking this JWT as an anonymous session token.
  # @!attribute [r] sid
  #   @return [String, nil] Refresh-token family/session identifier (`rfs_...`).
  # @!attribute [r] pid
  #   @return [String] Principal identifier (`pid` claim if present, otherwise `sub`).
  # @!attribute [r] kind
  #   @return [String, nil] Token kind (`kind` claim if present, or `"anon"` when `anon == true`).
  # @!attribute [r] ctx
  #   @return [Hash] Server-controlled immutable context object stamped into the JWT.
  # @!attribute [r] raw_claims
  #   @return [Hash] Complete decoded JWT payload hash.
  AnonJwtClaims = Struct.new(
    :iss, :sub, :aud, :iat, :exp, :nbf, :jti, :anon, :sid, :pid, :kind, :ctx, :raw_claims,
    keyword_init: true
  ) do
    include ImmutableValue

    # Builds {AnonJwtClaims} from a decoded JWT payload hash.
    #
    # @param data [Hash] Decoded JWT payload.
    # @return [AnonJwtClaims]
    def self.from_hash(data)
      ctx = data["ctx"].is_a?(Hash) ? data["ctx"].dup.freeze : {}.freeze
      anon_flag = data["anon"] == true || (data["anon"].nil? && data["kind"] == "anon")
      pid_val = data["pid"].is_a?(String) && !data["pid"].empty? ? data["pid"] : data["sub"]
      kind_val = if data.key?("kind")
                   data["kind"]
                 elsif anon_flag
                   "anon"
                 end
      new(
        iss: data["iss"],
        sub: data["sub"],
        aud: data["aud"],
        iat: data["iat"]&.to_i,
        exp: data["exp"]&.to_i,
        nbf: data["nbf"]&.to_i,
        jti: data["jti"],
        anon: anon_flag,
        sid: data["sid"],
        pid: pid_val,
        kind: kind_val,
        ctx: ctx,
        raw_claims: data.dup.freeze
      )
    end
  end

  # Response payload returned by `POST /v1/sessions`.
  #
  # @!attribute [r] principal_id
  #   @return [String] Canonical principal identifier (`prn_...`).
  # @!attribute [r] access_token
  #   @return [String] Short-lived signed Bearer JWT.
  # @!attribute [r] refresh_token
  #   @return [String, nil] Rotating opaque refresh token (`asr_...`) in bearer mode, or `nil` in cookie mode.
  # @!attribute [r] token_type
  #   @return [String] Token scheme (`"Bearer"`).
  # @!attribute [r] expires_in
  #   @return [Integer] Access token lifetime in seconds.
  # @!attribute [r] expires_at
  #   @return [Integer] Access token expiry Unix timestamp in seconds.
  # @!attribute [r] alg
  #   @return [String, nil] Signing algorithm used for `access_token`.
  # @!attribute [r] deduped
  #   @return [Boolean] `true` when an existing active principal was returned via `dedupe_key`.
  # @!attribute [r] session_type
  #   @return [String, nil] Recorded session type (`"human"` or `"agent"`), or `nil` when unknown.
  MintSessionResponse = Struct.new(
    :principal_id, :access_token, :refresh_token, :token_type, :expires_in, :expires_at, :alg, :deduped, :session_type,
    keyword_init: true
  ) do
    include ImmutableValue

    # Builds a {MintSessionResponse} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [MintSessionResponse]
    def self.from_hash(data)
      st = data["session_type"]
      new(
        principal_id: data["principal_id"].to_s,
        access_token: data["access_token"].to_s,
        refresh_token: data["refresh_token"],
        token_type: (data["token_type"] || "Bearer").to_s,
        expires_in: data["expires_in"].to_i,
        expires_at: data["expires_at"].to_i,
        alg: data["alg"],
        deduped: data["deduped"] == true,
        session_type: SESSION_TYPES.include?(st) ? st : nil
      )
    end
  end

  # Response payload returned by `POST /v1/sessions/refresh`.
  #
  # @!attribute [r] principal_id
  #   @return [String] Canonical principal identifier (`prn_...`).
  # @!attribute [r] access_token
  #   @return [String] Newly minted short-lived Bearer JWT.
  # @!attribute [r] refresh_token
  #   @return [String, nil] Newly rotated opaque refresh token (`asr_...`) in bearer mode, or `nil` in cookie mode.
  # @!attribute [r] token_type
  #   @return [String] Token scheme (`"Bearer"`).
  # @!attribute [r] expires_in
  #   @return [Integer] Access token lifetime in seconds.
  # @!attribute [r] expires_at
  #   @return [Integer] Access token expiry Unix timestamp in seconds.
  # @!attribute [r] alg
  #   @return [String, nil] Signing algorithm used for `access_token`.
  RefreshSessionResponse = Struct.new(
    :principal_id, :access_token, :refresh_token, :token_type, :expires_in, :expires_at, :alg,
    keyword_init: true
  ) do
    include ImmutableValue

    # Builds a {RefreshSessionResponse} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [RefreshSessionResponse]
    def self.from_hash(data)
      new(
        principal_id: data["principal_id"].to_s,
        access_token: data["access_token"].to_s,
        refresh_token: data["refresh_token"],
        token_type: (data["token_type"] || "Bearer").to_s,
        expires_in: data["expires_in"].to_i,
        expires_at: data["expires_at"].to_i,
        alg: data["alg"]
      )
    end
  end

  # Response payload returned by `POST /v1/claims/redirect`.
  #
  # @!attribute [r] ticket_id
  #   @return [String] Claim ticket identifier (`clm_...`).
  # @!attribute [r] state
  #   @return [String] Opaque OAuth `state` parameter bound to the caller's anonymous session.
  # @!attribute [r] expires_at
  #   @return [Integer] Ticket expiry Unix timestamp in seconds.
  RedirectClaimStarted = Struct.new(:ticket_id, :state, :expires_at, keyword_init: true) do
    include ImmutableValue

    # Builds a {RedirectClaimStarted} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [RedirectClaimStarted]
    def self.from_hash(data)
      new(
        ticket_id: data["ticket_id"].to_s,
        state: data["state"].to_s,
        expires_at: data["expires_at"].to_i
      )
    end
  end

  # Response payload returned by `POST /v1/claims/handoff`.
  #
  # @!attribute [r] handoff_id
  #   @return [String] Claim ticket identifier (`clm_...`) passed to `/v1/claims/handoff/poll`.
  # @!attribute [r] claim_code
  #   @return [String] Short human-enterable claim code (`XXXX-YYYY`).
  # @!attribute [r] expires_at
  #   @return [Integer] Handoff expiry Unix timestamp in seconds.
  HandoffClaimStarted = Struct.new(:handoff_id, :claim_code, :expires_at, keyword_init: true) do
    include ImmutableValue

    # Builds a {HandoffClaimStarted} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [HandoffClaimStarted]
    def self.from_hash(data)
      new(
        handoff_id: data["handoff_id"].to_s,
        claim_code: data["claim_code"].to_s,
        expires_at: data["expires_at"].to_i
      )
    end
  end

  # Active PKCE cross-context handoff returned by {Client#start_handoff}.
  #
  # @!attribute [r] handoff_id
  #   @return [String] Handoff ticket identifier (`clm_...`).
  # @!attribute [r] claim_code
  #   @return [String] Human-enterable claim code (`XXXX-YYYY`).
  # @!attribute [r] handoff_secret
  #   @return [String] High-entropy client-side PKCE secret retained locally for polling.
  # @!attribute [r] expires_at
  #   @return [Integer] Handoff expiry Unix timestamp in seconds.
  ActiveHandoff = Struct.new(:handoff_id, :claim_code, :handoff_secret, :expires_at, keyword_init: true) do
    include ImmutableValue
  end

  # Active anonymous session credentials returned by {Client#ensure_session}.
  #
  # @!attribute [r] principal_id
  #   @return [String] Stable canonical principal identifier (`prn_...`).
  # @!attribute [r] access_token
  #   @return [String] Short-lived signed Bearer JWT.
  # @!attribute [r] expires_at
  #   @return [Integer] Access token expiry Unix timestamp in seconds.
  ActiveAnonSession = Struct.new(:principal_id, :access_token, :expires_at, keyword_init: true) do
    include ImmutableValue
  end

  # Result of atomically claiming an anonymous principal into a full auth provider account.
  #
  # @!attribute [r] outcome
  #   @return [String] `"promoted"` or `"merged"`.
  # @!attribute [r] principal_id
  #   @return [String] Canonical surviving principal identifier (`prn_...`).
  # @!attribute [r] merged_from_principal_id
  #   @return [String, nil] Previous anonymous principal ID when merged, or `nil` when promoted.
  # @!attribute [r] provider
  #   @return [String] Auth provider slug (e.g. `"workos"`, `"clerk"`, `"twitch"`).
  # @!attribute [r] provider_user_id
  #   @return [String] Upstream provider user identifier.
  # @!attribute [r] context_json
  #   @return [String] Raw JSON string of server-controlled context attached to the claimed principal.
  # @!attribute [r] should_write_external_id
  #   @return [Boolean] `true` when the host backend may persist `principal_id` to the provider's `external_id`.
  # @!attribute [r] idempotent_replay
  #   @return [Boolean] `true` when this response is an idempotent replay of an already-completed claim.
  ClaimOutcome = Struct.new(
    :outcome, :principal_id, :merged_from_principal_id, :provider, :provider_user_id,
    :context_json, :should_write_external_id, :idempotent_replay,
    keyword_init: true
  ) do
    include ImmutableValue

    # Builds a {ClaimOutcome} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [ClaimOutcome]
    def self.from_hash(data)
      merged_from = data["merged_from_principal_id"]
      merged_from = nil if merged_from.is_a?(String) && merged_from.empty?
      new(
        outcome: data["outcome"].to_s,
        principal_id: data["principal_id"].to_s,
        merged_from_principal_id: merged_from,
        provider: data["provider"].to_s,
        provider_user_id: data["provider_user_id"].to_s,
        context_json: data["context_json"].is_a?(String) ? data["context_json"] : "{}",
        should_write_external_id: data["should_write_external_id"] == true,
        idempotent_replay: data["idempotent_replay"] == true
      )
    end
  end

  # Response payload returned by `POST /v1/claims/handoff/poll`.
  #
  # @!attribute [r] status
  #   @return [String] Current handoff state: `"pending"`, `"redeemed"`, or `"expired"`.
  # @!attribute [r] claim
  #   @return [ClaimOutcome, nil] Completed claim outcome once redeemed, otherwise `nil`.
  HandoffPollResponse = Struct.new(:status, :claim, keyword_init: true) do
    include ImmutableValue

    # Builds a {HandoffPollResponse} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [HandoffPollResponse]
    def self.from_hash(data)
      claim_hash = data["claim"]
      new(
        status: data["status"].to_s,
        claim: claim_hash.is_a?(Hash) ? ClaimOutcome.from_hash(claim_hash) : nil
      )
    end
  end

  # Response payload returned by `POST /v1/claims/deferred`.
  #
  # @!attribute [r] ticket_id
  #   @return [String] Claim ticket identifier (`clm_...`).
  # @!attribute [r] deferred_token
  #   @return [String] One-time deferred claim token (`dct_...`) for receipt emails or SMS links.
  # @!attribute [r] expires_at
  #   @return [Integer] Token expiry Unix timestamp in seconds.
  DeferredClaimCreated = Struct.new(:ticket_id, :deferred_token, :expires_at, keyword_init: true) do
    include ImmutableValue

    # Builds a {DeferredClaimCreated} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [DeferredClaimCreated]
    def self.from_hash(data)
      new(
        ticket_id: data["ticket_id"].to_s,
        deferred_token: data["deferred_token"].to_s,
        expires_at: data["expires_at"].to_i
      )
    end
  end

  # Server-side principal record returned by `GET /v1/principals/:id` and `PATCH /v1/principals/:id/context`.
  #
  # @!attribute [r] id
  #   @return [String] Principal identifier (`prn_...`).
  # @!attribute [r] project_id
  #   @return [String] Owning project identifier (`prj_...`).
  # @!attribute [r] status
  #   @return [String] Current principal lifecycle status.
  # @!attribute [r] merged_into_id
  #   @return [String, nil] Target canonical principal ID when merged, otherwise `nil`.
  # @!attribute [r] context_json
  #   @return [String] Raw JSON string of server-controlled context.
  # @!attribute [r] created_at
  #   @return [Integer] Creation Unix timestamp in seconds.
  # @!attribute [r] last_seen_at
  #   @return [Integer] Last-seen Unix timestamp in seconds.
  # @!attribute [r] expires_at
  #   @return [Integer] Expiry Unix timestamp in seconds for unclaimed anonymous principals.
  # @!attribute [r] claimed_at
  #   @return [Integer, nil] Claim Unix timestamp in seconds, or `nil` if unclaimed.
  # @!attribute [r] session_type
  #   @return [String, nil] Recorded session type (`"human"` or `"agent"`), or `nil` when unknown.
  PrincipalInfo = Struct.new(
    :id, :project_id, :status, :merged_into_id, :context_json,
    :created_at, :last_seen_at, :expires_at, :claimed_at, :session_type,
    keyword_init: true
  ) do
    include ImmutableValue

    # Builds a {PrincipalInfo} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [PrincipalInfo]
    def self.from_hash(data)
      st = data["session_type"]
      new(
        id: data["id"].to_s,
        project_id: data["project_id"].to_s,
        status: data["status"].to_s,
        merged_into_id: data["merged_into_id"],
        context_json: data["context_json"].is_a?(String) ? data["context_json"] : "{}",
        created_at: data["created_at"].to_i,
        last_seen_at: data["last_seen_at"].to_i,
        expires_at: data["expires_at"].to_i,
        claimed_at: data["claimed_at"]&.to_i,
        session_type: SESSION_TYPES.include?(st) ? st : nil
      )
    end
  end

  # Response payload returned by `POST /v1/principals/resolve`.
  #
  # @!attribute [r] found
  #   @return [Boolean] `true` when a `provider_links` mapping exists.
  # @!attribute [r] principal_id
  #   @return [String, nil] Canonical principal identifier (`prn_...`) when found, otherwise `nil`.
  # @!attribute [r] external_id_synced
  #   @return [Boolean] Whether `external_id` write-back has been recorded as synced.
  ResolveProviderResponse = Struct.new(:found, :principal_id, :external_id_synced, keyword_init: true) do
    include ImmutableValue

    # Builds a {ResolveProviderResponse} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [ResolveProviderResponse]
    def self.from_hash(data)
      new(
        found: data["found"] == true,
        principal_id: data["principal_id"],
        external_id_synced: data["external_id_synced"] == true
      )
    end
  end

  # Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Devise, OmniAuth, custom auth).
  #
  # @!attribute [r] provider
  #   @return [String] Stable provider slug stored in `provider_links`.
  # @!attribute [r] user_id
  #   @return [String] User identifier assigned by your auth system.
  # @!attribute [r] external_id
  #   @return [String, nil] Optional canonical `prn_...` ID already stored on your provider's `external_id`.
  # @!attribute [r] email
  #   @return [String, nil] Optional user email address for deferred claim receipt verification.
  # @!attribute [r] email_verified
  #   @return [Boolean] Whether your auth provider verified ownership of `email`.
  # @!attribute [r] org_id
  #   @return [String, nil] Optional active organization identifier.
  AuthenticatedUserInput = Struct.new(
    :provider, :user_id, :external_id, :email, :email_verified, :org_id,
    keyword_init: true
  ) do
    include ImmutableValue

    # Coerces a Hash or {AuthenticatedUserInput} into an {AuthenticatedUserInput}.
    #
    # @param value [AuthenticatedUserInput, Hash, nil] Candidate input.
    # @return [AuthenticatedUserInput, nil]
    def self.coerce(value)
      return nil if value.nil?
      return value if value.is_a?(self)

      raise ArgumentError, "authenticated_user must be an AuthenticatedUserInput or Hash" unless value.is_a?(Hash)

      new(
        provider: (value[:provider] || value["provider"]).to_s,
        user_id: (value[:user_id] || value["user_id"]).to_s,
        external_id: value[:external_id] || value["external_id"],
        email: value[:email] || value["email"],
        email_verified: value.key?(:email_verified) ? value[:email_verified] == true : value["email_verified"] == true,
        org_id: value[:org_id] || value["org_id"]
      )
    end
  end

  # Verified anonymous session resolved locally from a Bearer JWT via cached JWKS.
  #
  # @!attribute [r] kind
  #   @return [String] Always `"anonymous"`.
  # @!attribute [r] principal_id
  #   @return [String] Stable canonical principal identifier (`prn_...`).
  # @!attribute [r] is_anonymous
  #   @return [Boolean] Always `true`.
  # @!attribute [r] context
  #   @return [Hash] Server-controlled immutable context object embedded in the JWT (`ctx`).
  # @!attribute [r] expires_at
  #   @return [Integer] Token expiration Unix timestamp in seconds.
  # @!attribute [r] claims
  #   @return [AnonJwtClaims] Full verified anonymous JWT claims.
  AnonymousSession = Struct.new(
    :kind, :principal_id, :is_anonymous, :context, :expires_at, :claims,
    keyword_init: true
  ) do
    include ImmutableValue

    # Returns `true` for anonymous sessions.
    #
    # @return [Boolean]
    def anonymous?
      true
    end

    # Returns `false` for anonymous sessions.
    #
    # @return [Boolean]
    def authenticated?
      false
    end
  end

  # Authenticated session resolved by pairing an existing auth user with its canonical AnonSession `principal_id`.
  #
  # @!attribute [r] kind
  #   @return [String] Always `"authenticated"`.
  # @!attribute [r] principal_id
  #   @return [String] Canonical surviving principal ID (`prn_...` when linked, or `user_id` when unlinked).
  # @!attribute [r] principal_linked
  #   @return [Boolean] `true` when `principal_id` resolved to a linked AnonSession `prn_...` principal.
  # @!attribute [r] is_anonymous
  #   @return [Boolean] Always `false`.
  # @!attribute [r] provider
  #   @return [String] Provider slug supplied by your auth system.
  # @!attribute [r] user_id
  #   @return [String] User identifier supplied by your auth system.
  # @!attribute [r] org_id
  #   @return [String, nil] Active organization identifier, if supplied.
  # @!attribute [r] email
  #   @return [String, nil] User email address, if supplied.
  AuthenticatedSession = Struct.new(
    :kind, :principal_id, :principal_linked, :is_anonymous, :provider, :user_id, :org_id, :email,
    keyword_init: true
  ) do
    include ImmutableValue

    # Returns `false` for authenticated sessions.
    #
    # @return [Boolean]
    def anonymous?
      false
    end

    # Returns `true` for authenticated sessions.
    #
    # @return [Boolean]
    def authenticated?
      true
    end
  end

  # Single public key entry inside a JWKS document (RFC 7517 EC/RSA and RFC 9964 ML-DSA AKP).
  #
  # @!attribute [r] kty
  #   @return [String] Key type (`"EC"`, `"RSA"`, or RFC 9964 `"AKP"` for ML-DSA).
  # @!attribute [r] kid
  #   @return [String, nil] Key identifier matched against the JWT header `kid`.
  # @!attribute [r] alg
  #   @return [String, nil] Intended signing algorithm (`"ES256"`, `"RS256"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
  # @!attribute [r] use
  #   @return [String, nil] Intended key use (typically `"sig"`).
  # @!attribute [r] crv
  #   @return [String, nil] Elliptic curve name for EC keys (e.g. `"P-256"`).
  # @!attribute [r] x
  #   @return [String, nil] Base64url-encoded EC `x` coordinate.
  # @!attribute [r] y
  #   @return [String, nil] Base64url-encoded EC `y` coordinate.
  # @!attribute [r] n
  #   @return [String, nil] Base64url-encoded RSA modulus.
  # @!attribute [r] e
  #   @return [String, nil] Base64url-encoded RSA public exponent.
  # @!attribute [r] pub
  #   @return [String, nil] Base64url-encoded RFC 9964 AKP raw public key for ML-DSA.
  JwkKey = Struct.new(:kty, :kid, :alg, :use, :crv, :x, :y, :n, :e, :pub, keyword_init: true) do
    include ImmutableValue

    # Builds a {JwkKey} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [JwkKey]
    def self.from_hash(data)
      new(
        kty: data["kty"].to_s,
        kid: data["kid"],
        alg: data["alg"],
        use: data["use"],
        crv: data["crv"],
        x: data["x"],
        y: data["y"],
        n: data["n"],
        e: data["e"],
        pub: data["pub"]
      )
    end
  end

  # JSON Web Key Set (JWKS) response document returned by `/.well-known/jwks.json`.
  #
  # @!attribute [r] keys
  #   @return [Array<JwkKey>] Active and retiring public keys published for the project.
  JwksDocument = Struct.new(:keys, keyword_init: true) do
    include ImmutableValue

    # Builds a {JwksDocument} from a parsed JSON hash.
    #
    # @param data [Hash] Parsed JSON object.
    # @return [JwksDocument]
    def self.from_hash(data)
      raw_keys = data["keys"].is_a?(Array) ? data["keys"] : []
      parsed = raw_keys.grep(Hash).map { |item| JwkKey.from_hash(item) }.freeze
      new(keys: parsed)
    end
  end

  # Unverified claims peeked from a compact JWT payload strictly for pre-verification routing.
  #
  # @!attribute [r] iss
  #   @return [String, nil] Unverified `iss` claim, if present.
  # @!attribute [r] aud
  #   @return [String, Array<String>, nil] Unverified `aud` claim, if present.
  # @!attribute [r] anon
  #   @return [Boolean, nil] Unverified `anon` claim, if present.
  UnverifiedJwtPeek = Struct.new(:iss, :aud, :anon, keyword_init: true) do
    include ImmutableValue
  end

  # Server-minted session paired with any `Set-Cookie` header to forward to the browser.
  #
  # @!attribute [r] session
  #   @return [MintSessionResponse] Minted session credentials.
  # @!attribute [r] set_cookie
  #   @return [String, nil] `Set-Cookie` header value returned by AnonSession, or `nil`.
  MintedSession = Struct.new(:session, :set_cookie, keyword_init: true) do
    include ImmutableValue
  end

  # Event payload passed to the `on_promote` server hook when a new account adopts a guest principal.
  #
  # @!attribute [r] principal_id
  #   @return [String] Canonical principal identifier promoted onto the new account (`prn_...`).
  # @!attribute [r] provider
  #   @return [String] Provider slug supplied during the claim.
  # @!attribute [r] user_id
  #   @return [String] User identifier in your auth system.
  # @!attribute [r] context
  #   @return [Hash] Parsed server-controlled JSON context originally attached to the principal.
  # @!attribute [r] should_write_external_id
  #   @return [Boolean] `true` when the host app may persist `principal_id` to the provider's `external_id`.
  # @!attribute [r] outcome
  #   @return [ClaimOutcome] Full claim outcome returned by AnonSession.
  PromoteHookEvent = Struct.new(
    :principal_id, :provider, :user_id, :context, :should_write_external_id, :outcome,
    keyword_init: true
  ) do
    include ImmutableValue
  end

  # Event payload passed to the `on_merge` server hook when a guest merges into an existing account.
  #
  # @!attribute [r] from_principal_id
  #   @return [String] Guest principal ID whose application rows should be re-parented (`prn_...`).
  # @!attribute [r] to_principal_id
  #   @return [String] Existing account's canonical surviving principal ID (`prn_...`).
  # @!attribute [r] provider
  #   @return [String] Provider slug supplied during the claim.
  # @!attribute [r] user_id
  #   @return [String] User identifier in your auth system.
  # @!attribute [r] context
  #   @return [Hash] Parsed server-controlled JSON context originally attached to the merged principal.
  # @!attribute [r] outcome
  #   @return [ClaimOutcome] Full claim outcome returned by AnonSession.
  MergeHookEvent = Struct.new(
    :from_principal_id, :to_principal_id, :provider, :user_id, :context, :outcome,
    keyword_init: true
  ) do
    include ImmutableValue
  end

  # Normalized result returned by {Server#claim}.
  #
  # @!attribute [r] outcome
  #   @return [String] `"promoted"` or `"merged"`.
  # @!attribute [r] principal_id
  #   @return [String] Canonical surviving principal identifier (`prn_...`).
  # @!attribute [r] merged_from_principal_id
  #   @return [String, nil] Guest principal ID whose rows should be re-parented on merge, or `nil`.
  # @!attribute [r] provider
  #   @return [String] Auth provider slug.
  # @!attribute [r] user_id
  #   @return [String] User identifier in your auth system.
  # @!attribute [r] context
  #   @return [Hash] Parsed server-controlled JSON context originally attached to the claimed principal.
  # @!attribute [r] should_write_external_id
  #   @return [Boolean] `true` when the host app may persist `principal_id` to the provider's `external_id`.
  # @!attribute [r] idempotent_replay
  #   @return [Boolean] `true` when this response is an idempotent replay of an already-completed claim.
  # @!attribute [r] clear_cookie_header
  #   @return [String, nil] `Set-Cookie` header value clearing `as_refresh`, or `nil`.
  # @!attribute [r] raw
  #   @return [ClaimOutcome] Underlying API `ClaimOutcome` payload.
  ClaimResult = Struct.new(
    :outcome, :principal_id, :merged_from_principal_id, :provider, :user_id,
    :context, :should_write_external_id, :idempotent_replay, :clear_cookie_header, :raw,
    keyword_init: true
  ) do
    include ImmutableValue
  end

  # Verified `principal.promoted` webhook event emitted when a new account adopts a guest principal.
  #
  # @!attribute [r] type
  #   @return [String] Always `"principal.promoted"`.
  # @!attribute [r] delivery_id
  #   @return [String, nil] Delivery identifier from `X-AnonSession-Delivery`, if present.
  # @!attribute [r] principal_id
  #   @return [String] Canonical promoted principal identifier (`prn_...`).
  # @!attribute [r] provider
  #   @return [String] Auth provider slug.
  # @!attribute [r] user_id
  #   @return [String] Upstream provider user identifier.
  # @!attribute [r] context
  #   @return [Hash] Parsed server-controlled JSON context attached to the promoted principal.
  # @!attribute [r] should_write_external_id
  #   @return [Boolean] `true` when the host app may persist `principal_id` to the provider's `external_id`.
  # @!attribute [r] raw
  #   @return [ClaimOutcome] Underlying `ClaimOutcome` payload.
  PrincipalPromotedWebhookEvent = Struct.new(
    :type, :delivery_id, :principal_id, :provider, :user_id, :context, :should_write_external_id, :raw,
    keyword_init: true
  ) do
    include ImmutableValue
  end

  # Verified `principal.merged` webhook event emitted when a guest principal merges into an existing account.
  #
  # @!attribute [r] type
  #   @return [String] Always `"principal.merged"`.
  # @!attribute [r] delivery_id
  #   @return [String, nil] Delivery identifier from `X-AnonSession-Delivery`, if present.
  # @!attribute [r] principal_id
  #   @return [String] Surviving canonical principal identifier (`prn_...`).
  # @!attribute [r] merged_from_principal_id
  #   @return [String] Guest principal ID whose application rows should be re-parented (`prn_...`).
  # @!attribute [r] provider
  #   @return [String] Auth provider slug.
  # @!attribute [r] user_id
  #   @return [String] Upstream provider user identifier.
  # @!attribute [r] context
  #   @return [Hash] Parsed server-controlled JSON context attached to the merged guest principal.
  # @!attribute [r] raw
  #   @return [ClaimOutcome] Underlying `ClaimOutcome` payload.
  PrincipalMergedWebhookEvent = Struct.new(
    :type, :delivery_id, :principal_id, :merged_from_principal_id, :provider, :user_id, :context, :raw,
    keyword_init: true
  ) do
    include ImmutableValue
  end

  # Verified `principal.expired` webhook event emitted when unclaimed anonymous principals pass their TTL.
  #
  # @!attribute [r] type
  #   @return [String] Always `"principal.expired"`.
  # @!attribute [r] delivery_id
  #   @return [String, nil] Delivery identifier from `X-AnonSession-Delivery`, if present.
  # @!attribute [r] principal_ids
  #   @return [Array<String>] Expired anonymous principal IDs (`prn_...`) eligible for cleanup.
  PrincipalExpiredWebhookEvent = Struct.new(:type, :delivery_id, :principal_ids, keyword_init: true) do
    include ImmutableValue
  end
end
