# frozen_string_literal: true

require_relative "test_helper"

class WebhookTest < Minitest::Test
  include TestHelpers

  SECRET = "whsec_test_secret_12345"

  def test_verify_webhook_signature_valid_and_invalid_cases
    now = 1_700_000_000
    body = '{"principal_id":"prn_1"}'
    sig = sign_webhook(secret: SECRET, timestamp: now, raw_body: body)

    assert AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: sig, raw_body: body, now_sec: now
    )
    # Uppercase hex accepted
    assert AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: sig.upcase.sub("T=", "t=").sub("V1=", "v1="), raw_body: body, now_sec: now
    )
    # Boundary tolerance +/-300s
    assert AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: sig, raw_body: body, now_sec: now + 300
    )
    refute AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: sig, raw_body: body, now_sec: now + 301
    )
    # Tampered body
    refute AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: sig, raw_body: '{"principal_id":"prn_2"}', now_sec: now
    )
    # Wrong secret
    refute AnonSession::Webhook.verify_webhook_signature(
      secret: "whsec_wrong", header: sig, raw_body: body, now_sec: now
    )
    # Malformed header
    refute AnonSession::Webhook.verify_webhook_signature(
      secret: SECRET, header: "invalid", raw_body: body, now_sec: now
    )
  end

  def test_verify_and_handle_promoted_merged_and_expired_webhooks
    now = 1_700_000_000
    events_seen = []

    # 1. principal.promoted (also verifies Rack HTTP_* env header support)
    promoted_body = JSON.generate(
      principal_id: "prn_promo",
      provider: "workos",
      provider_user_id: "user_1",
      context_json: '{"plan":"trial"}',
      should_write_external_id: true,
      idempotent_replay: false
    )
    promoted_headers = {
      "HTTP_X_ANONSESSION_SIGNATURE" => sign_webhook(secret: SECRET, timestamp: now, raw_body: promoted_body),
      "HTTP_X_ANONSESSION_EVENT" => "principal.promoted",
      "HTTP_X_ANONSESSION_DELIVERY" => "evt_1"
    }
    promoted = AnonSession::Webhook.handle_webhook(
      headers: promoted_headers,
      raw_body: promoted_body,
      secret: SECRET,
      now_sec: now,
      on_promoted: ->(ev) { events_seen << [:promoted, ev.principal_id, ev.context["plan"]] },
      on_event: ->(ev) { events_seen << [:any, ev.type] }
    )
    assert_instance_of AnonSession::PrincipalPromotedWebhookEvent, promoted
    assert_equal "evt_1", promoted.delivery_id
    assert_equal true, promoted.should_write_external_id
    assert_equal({ "plan" => "trial" }, promoted.context)

    # 2. principal.merged
    merged_body = JSON.generate(
      principal_id: "prn_surviving",
      merged_from_principal_id: "prn_guest",
      provider: "clerk",
      provider_user_id: "user_2",
      context_json: '{"cart_items":3}'
    )
    merged_headers = {
      "X-AnonSession-Signature" => sign_webhook(secret: SECRET, timestamp: now, raw_body: merged_body),
      "X-AnonSession-Event" => "principal.merged",
      "X-AnonSession-Delivery" => "evt_2"
    }
    merged = AnonSession::Webhook.handle_webhook(
      headers: merged_headers,
      raw_body: merged_body,
      secret: SECRET,
      now_sec: now,
      on_merged: ->(ev) { events_seen << [:merged, ev.merged_from_principal_id, ev.principal_id] }
    )
    assert_instance_of AnonSession::PrincipalMergedWebhookEvent, merged
    assert_equal "prn_guest", merged.merged_from_principal_id
    assert_equal({ "cart_items" => 3 }, merged.context)

    # 3. principal.expired
    expired_body = JSON.generate(principal_ids: %w[prn_old_1 prn_old_2])
    expired_headers = {
      "x-anonsession-signature" => sign_webhook(secret: SECRET, timestamp: now, raw_body: expired_body),
      "x-anonsession-event" => "principal.expired"
    }
    expired = AnonSession::Webhook.handle_webhook(
      headers: expired_headers,
      raw_body: expired_body,
      secret: SECRET,
      now_sec: now,
      on_expired: ->(ev) { events_seen << [:expired, ev.principal_ids] }
    )
    assert_instance_of AnonSession::PrincipalExpiredWebhookEvent, expired
    assert_equal %w[prn_old_1 prn_old_2], expired.principal_ids

    assert_equal [
      [:promoted, "prn_promo", "trial"],
      [:any, "principal.promoted"],
      [:merged, "prn_guest", "prn_surviving"],
      [:expired, %w[prn_old_1 prn_old_2]]
    ], events_seen
  end

  def test_verify_webhook_request_rejects_bad_signature_unknown_event_and_malformed_merged
    now = 1_700_000_000
    body = '{"principal_id":"prn_1","provider":"workos","provider_user_id":"u1"}'

    err_sig = assert_raises(AnonSession::Error) do
      AnonSession::Webhook.verify_webhook_request(
        headers: { "X-AnonSession-Event" => "principal.promoted", "X-AnonSession-Signature" => "t=1,v1=deadbeef" },
        raw_body: body,
        secret: SECRET,
        now_sec: now
      )
    end
    assert_equal 401, err_sig.status
    assert_equal "invalid_webhook_signature", err_sig.code

    err_merged = assert_raises(AnonSession::Error) do
      AnonSession::Webhook.verify_webhook_request(
        headers: {
          "X-AnonSession-Event" => "principal.merged",
          "X-AnonSession-Signature" => sign_webhook(secret: SECRET, timestamp: now, raw_body: body)
        },
        raw_body: body,
        secret: SECRET,
        now_sec: now
      )
    end
    assert_equal 400, err_merged.status
    assert_equal "invalid_webhook_payload", err_merged.code

    err_unknown = assert_raises(AnonSession::Error) do
      AnonSession::Webhook.verify_webhook_request(
        headers: {
          "X-AnonSession-Event" => "principal.deleted",
          "X-AnonSession-Signature" => sign_webhook(secret: SECRET, timestamp: now, raw_body: body)
        },
        raw_body: body,
        secret: SECRET,
        now_sec: now
      )
    end
    assert_equal 400, err_unknown.status
    assert_equal "unknown_webhook_event", err_unknown.code
  end
end
