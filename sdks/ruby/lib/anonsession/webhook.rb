# frozen_string_literal: true

require "json"
require "openssl"
require_relative "error"
require_relative "http"
require_relative "policy"
require_relative "types"

module AnonSession
  # Signed webhook verification and typed event dispatch for `X-AnonSession-Signature`.
  #
  # Verifies HMAC-SHA256 signatures using constant-time comparison and enforces a replay
  # window (default `±300` seconds).
  #
  # @example Verifying and handling an incoming webhook
  #   event = AnonSession::Webhook.handle_webhook(
  #     headers: request.headers,
  #     raw_body: request.raw_post,
  #     secret: ENV.fetch("ANONSESSION_WEBHOOK_SECRET"),
  #     on_merged: ->(ev) { migrate_owner(ev.merged_from_principal_id, ev.principal_id) }
  #   )
  module Webhook
    # Default allowed timestamp drift in seconds (`±300` seconds).
    #
    # @return [Integer]
    DEFAULT_TOLERANCE_SECONDS = 300

    module_function

    # Constant-time string comparison using `OpenSSL.fixed_length_secure_compare` when
    # available (Ruby 3.0+) or a constant-time bytewise XOR fallback.
    #
    # @param left [String] First string to compare.
    # @param right [String] Second string to compare.
    # @return [Boolean] `true` iff both strings have identical bytes and length.
    def secure_compare(left, right)
      return false unless left.is_a?(String) && right.is_a?(String)

      left_bin = left.b
      right_bin = right.b
      return false unless left_bin.bytesize == right_bin.bytesize

      if OpenSSL.respond_to?(:fixed_length_secure_compare)
        return OpenSSL.fixed_length_secure_compare(left_bin, right_bin)
      end

      diff = 0
      left_bin.bytes.zip(right_bin.bytes) { |x, y| diff |= (x ^ y) }
      diff.zero?
    end

    # Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` webhook header using HMAC-SHA256.
    #
    # @param secret [String] Project webhook signing secret (`whsec_...`).
    # @param header [String, nil] Raw `X-AnonSession-Signature` header value.
    # @param raw_body [String] Exact raw request body bytes received over the wire before JSON parsing.
    # @param tolerance_sec [Integer] Maximum permitted timestamp drift in seconds (default: `300`).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic testing.
    # @return [Boolean] `true` if timestamp is within tolerance and the HMAC-SHA256 signature matches.
    def verify_webhook_signature(secret:, header:, raw_body:, tolerance_sec: DEFAULT_TOLERANCE_SECONDS, now_sec: nil)
      return false unless secret.is_a?(String) && !secret.empty?
      return false unless header.is_a?(String) && !header.empty?
      return false unless raw_body.is_a?(String)

      now = now_sec.nil? ? Time.now.to_i : now_sec.to_i
      tolerance = tolerance_sec.nil? ? DEFAULT_TOLERANCE_SECONDS : tolerance_sec.to_i

      timestamp = nil
      sig_hex = nil

      header.split(",").each do |part|
        trimmed = part.strip
        if trimmed.start_with?("t=")
          ts_str = trimmed[2..]
          timestamp = ts_str.to_i if /\A-?\d+\z/.match?(ts_str)
        elsif trimmed.start_with?("v1=")
          sig_hex = trimmed[3..]
        end
      end

      return false if timestamp.nil? || sig_hex.nil? || sig_hex.empty?
      return false unless Policy.webhook_timestamp_fresh?(timestamp, now, tolerance)

      payload = "#{timestamp}.#{raw_body}"
      expected_hex = OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new("SHA256"), secret, payload)
      secure_compare(expected_hex, sig_hex.downcase)
    end

    # Verifies an incoming webhook request's signature, headers, and JSON body, returning a typed event.
    #
    # @param headers [Hash, Object] Incoming HTTP headers, Rack env, or request object.
    # @param raw_body [String] Exact raw request body string received over the wire.
    # @param secret [String] Project webhook signing secret (`whsec_...`).
    # @param tolerance_sec [Integer] Maximum allowed timestamp drift in seconds (default: `300`).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @return [PrincipalPromotedWebhookEvent, PrincipalMergedWebhookEvent, PrincipalExpiredWebhookEvent]
    #   Verified typed webhook event.
    # @raise [AnonSession::Error] With status `401` (`invalid_webhook_signature`) or `400`
    #   (`invalid_webhook_payload` / `unknown_webhook_event`).
    def verify_webhook_request(headers:, raw_body:, secret:, tolerance_sec: DEFAULT_TOLERANCE_SECONDS, now_sec: nil)
      signature = HttpHelpers.first_header(headers, "X-AnonSession-Signature").to_s
      event_type = HttpHelpers.first_header(headers, "X-AnonSession-Event").to_s
      delivery_id = HttpHelpers.first_header(headers, "X-AnonSession-Delivery")
      delivery_id = nil if delivery_id.is_a?(String) && delivery_id.empty?

      valid = verify_webhook_signature(
        secret: secret,
        header: signature,
        raw_body: raw_body,
        tolerance_sec: tolerance_sec,
        now_sec: now_sec
      )
      unless valid
        raise Error.new(
          status: 401,
          code: "invalid_webhook_signature",
          message: "X-AnonSession-Signature verification failed"
        )
      end

      begin
        parsed = JSON.parse(raw_body)
      rescue JSON::ParserError
        raise Error.new(
          status: 400,
          code: "invalid_webhook_payload",
          message: "Webhook body is not valid JSON"
        )
      end

      unless parsed.is_a?(Hash)
        raise Error.new(
          status: 400,
          code: "invalid_webhook_payload",
          message: "Webhook body must be a JSON object"
        )
      end

      case event_type
      when "principal.expired"
        raw_ids = parsed["principal_ids"]
        principal_ids = raw_ids.is_a?(Array) ? raw_ids.grep(String).freeze : [].freeze
        PrincipalExpiredWebhookEvent.new(
          type: "principal.expired",
          delivery_id: delivery_id,
          principal_ids: principal_ids
        )
      when "principal.promoted", "principal.merged"
        parse_claim_webhook_event(event_type, delivery_id, parsed)
      else
        label = event_type.empty? ? "(missing)" : event_type
        raise Error.new(
          status: 400,
          code: "unknown_webhook_event",
          message: "Unsupported X-AnonSession-Event header: #{label}"
        )
      end
    end

    # Verifies an incoming webhook request and dispatches it to matching typed handler callbacks.
    #
    # @param headers [Hash, Object] Incoming HTTP headers, Rack env, or request object.
    # @param raw_body [String] Exact raw request body string received over the wire.
    # @param secret [String] Project webhook signing secret (`whsec_...`).
    # @param tolerance_sec [Integer] Maximum allowed timestamp drift in seconds (default: `300`).
    # @param now_sec [Integer, nil] Optional current Unix timestamp override for deterministic tests.
    # @param on_promoted [#call, nil] Callback invoked for `principal.promoted` events.
    # @param on_merged [#call, nil] Callback invoked for `principal.merged` events.
    # @param on_expired [#call, nil] Callback invoked for `principal.expired` events.
    # @param on_event [#call, nil] Catch-all callback invoked for every verified event after specific handlers.
    # @return [PrincipalPromotedWebhookEvent, PrincipalMergedWebhookEvent, PrincipalExpiredWebhookEvent]
    #   Verified webhook event after handlers complete.
    # @raise [AnonSession::Error] When verification fails or the payload is malformed.
    def handle_webhook(
      headers:,
      raw_body:,
      secret:,
      tolerance_sec: DEFAULT_TOLERANCE_SECONDS,
      now_sec: nil,
      on_promoted: nil,
      on_merged: nil,
      on_expired: nil,
      on_event: nil
    )
      event = verify_webhook_request(
        headers: headers,
        raw_body: raw_body,
        secret: secret,
        tolerance_sec: tolerance_sec,
        now_sec: now_sec
      )

      case event.type
      when "principal.promoted"
        on_promoted&.call(event)
      when "principal.merged"
        on_merged&.call(event)
      when "principal.expired"
        on_expired&.call(event)
      end

      on_event&.call(event)
      event
    end

    # Parses a JSON context string into a frozen Hash, falling back to `{}` on invalid JSON.
    #
    # @param raw [String, nil] Raw JSON string.
    # @return [Hash] Parsed JSON object or `{}`.
    # @api private
    def parse_context_json(raw)
      return {}.freeze unless raw.is_a?(String) && !raw.empty?

      parsed = JSON.parse(raw)
      parsed.is_a?(Hash) ? parsed.freeze : {}.freeze
    rescue JSON::ParserError
      {}.freeze
    end

    # @api private
    def parse_claim_webhook_event(event_type, delivery_id, parsed)
      principal_id = parsed["principal_id"]
      provider = parsed["provider"]
      provider_user_id = parsed["provider_user_id"]

      unless principal_id.is_a?(String) && !principal_id.empty? &&
             provider.is_a?(String) && !provider.empty? &&
             provider_user_id.is_a?(String) && !provider_user_id.empty?
        raise Error.new(
          status: 400,
          code: "invalid_webhook_payload",
          message: "Malformed #{event_type} webhook payload"
        )
      end

      context_json = parsed["context_json"].is_a?(String) ? parsed["context_json"] : "{}"
      merged_from = parsed["merged_from_principal_id"]
      merged_from = nil unless merged_from.is_a?(String) && !merged_from.empty?
      should_write = parsed["should_write_external_id"] == true
      idempotent_replay = parsed["idempotent_replay"] == true

      raw_outcome = ClaimOutcome.new(
        outcome: event_type == "principal.merged" ? "merged" : "promoted",
        principal_id: principal_id,
        merged_from_principal_id: merged_from,
        provider: provider,
        provider_user_id: provider_user_id,
        context_json: context_json,
        should_write_external_id: should_write,
        idempotent_replay: idempotent_replay
      )

      if event_type == "principal.merged"
        unless merged_from
          raise Error.new(
            status: 400,
            code: "invalid_webhook_payload",
            message: "principal.merged payload missing merged_from_principal_id"
          )
        end

        return PrincipalMergedWebhookEvent.new(
          type: "principal.merged",
          delivery_id: delivery_id,
          principal_id: principal_id,
          merged_from_principal_id: merged_from,
          provider: provider,
          user_id: provider_user_id,
          context: parse_context_json(context_json),
          raw: raw_outcome
        )
      end

      PrincipalPromotedWebhookEvent.new(
        type: "principal.promoted",
        delivery_id: delivery_id,
        principal_id: principal_id,
        provider: provider,
        user_id: provider_user_id,
        context: parse_context_json(context_json),
        should_write_external_id: should_write,
        raw: raw_outcome
      )
    end
  end
end
