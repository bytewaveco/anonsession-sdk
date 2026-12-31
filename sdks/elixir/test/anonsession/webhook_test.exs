defmodule AnonSession.WebhookTest do
  use ExUnit.Case, async: true

  alias AnonSession.Error
  alias AnonSession.TestCryptoHelper
  alias AnonSession.Webhook
  alias AnonSession.WebhookEvent

  @secret "whsec_test_secret_123"

  test "verify_signature validates HMAC-SHA256 and enforces replay window" do
    now = 1_700_000_000
    body = ~s({"principal_id":"prn_1"})
    header = TestCryptoHelper.sign_webhook(@secret, now, body)

    assert Webhook.verify_signature(@secret, header, body, now_sec: now)
    [t_part, "v1=" <> sig_hex] = String.split(header, ",")
    upper_sig_header = t_part <> ",v1=" <> String.upcase(sig_hex)
    assert Webhook.verify_signature(@secret, upper_sig_header, body, now_sec: now)
    assert Webhook.verify_signature(@secret, header, body, now_sec: now + 300)
    refute Webhook.verify_signature(@secret, header, body, now_sec: now + 301)
    refute Webhook.verify_signature(@secret, header, body, now_sec: now - 301)
    refute Webhook.verify_signature(@secret, header, body <> " ", now_sec: now)
    refute Webhook.verify_signature("whsec_wrong", header, body, now_sec: now)
    refute Webhook.verify_signature(@secret, "t=abc,v1=deadbeef", body, now_sec: now)
    refute Webhook.verify_signature(@secret, "malformed", body, now_sec: now)
  end

  test "verify_request parses promoted, merged, and expired webhook events" do
    now = 1_700_000_000

    promoted_body =
      Jason.encode!(%{
        "principal_id" => "prn_guest",
        "provider" => "workos",
        "provider_user_id" => "usr_1",
        "context_json" => ~s({"plan":"pro"}),
        "should_write_external_id" => true
      })

    promoted_headers = [
      {"x-anonsession-signature", TestCryptoHelper.sign_webhook(@secret, now, promoted_body)},
      {"x-anonsession-event", "principal.promoted"},
      {"x-anonsession-delivery", "evt_1"}
    ]

    assert {:ok, %WebhookEvent{} = ev} =
             Webhook.verify_request(promoted_headers, promoted_body, @secret, now_sec: now)

    assert ev.type == "principal.promoted"
    assert ev.delivery_id == "evt_1"
    assert ev.principal_id == "prn_guest"
    assert ev.provider == "workos"
    assert ev.user_id == "usr_1"
    assert ev.context == %{"plan" => "pro"}
    assert ev.should_write_external_id == true

    merged_body =
      Jason.encode!(%{
        "principal_id" => "prn_existing",
        "merged_from_principal_id" => "prn_guest",
        "provider" => "clerk",
        "provider_user_id" => "usr_2",
        "context_json" => "{}"
      })

    merged_headers = [
      {"X-AnonSession-Signature", TestCryptoHelper.sign_webhook(@secret, now, merged_body)},
      {"X-AnonSession-Event", "principal.merged"}
    ]

    assert {:ok, %WebhookEvent{type: "principal.merged"} = merged_ev} =
             Webhook.verify_request(merged_headers, merged_body, @secret, now_sec: now)

    assert merged_ev.principal_id == "prn_existing"
    assert merged_ev.merged_from_principal_id == "prn_guest"

    expired_body = Jason.encode!(%{"principal_ids" => ["prn_a", "prn_b", 123]})

    expired_headers = %{
      "x-anonsession-signature" => TestCryptoHelper.sign_webhook(@secret, now, expired_body),
      "x-anonsession-event" => "principal.expired"
    }

    assert {:ok, %WebhookEvent{type: "principal.expired", principal_ids: ["prn_a", "prn_b"]}} =
             Webhook.verify_request(expired_headers, expired_body, @secret, now_sec: now)
  end

  test "verify_request rejects invalid signatures, malformed payloads, and unknown events" do
    now = 1_700_000_000
    body = ~s({"principal_id":"prn_1"})

    assert {:error, %Error{status: 401, code: "invalid_webhook_signature"}} =
             Webhook.verify_request([], body, @secret, now_sec: now)

    bad_json = "not-json"

    bad_json_headers = [
      {"x-anonsession-signature", TestCryptoHelper.sign_webhook(@secret, now, bad_json)},
      {"x-anonsession-event", "principal.promoted"}
    ]

    assert {:error, %Error{status: 400, code: "invalid_webhook_payload"}} =
             Webhook.verify_request(bad_json_headers, bad_json, @secret, now_sec: now)

    missing_merge_body =
      Jason.encode!(%{
        "principal_id" => "prn_1",
        "provider" => "clerk",
        "provider_user_id" => "usr_1"
      })

    missing_merge_sig = TestCryptoHelper.sign_webhook(@secret, now, missing_merge_body)

    missing_merge_headers = [
      {"x-anonsession-signature", missing_merge_sig},
      {"x-anonsession-event", "principal.merged"}
    ]

    assert {:error, %Error{status: 400, code: "invalid_webhook_payload"}} =
             Webhook.verify_request(
               missing_merge_headers,
               missing_merge_body,
               @secret,
               now_sec: now
             )

    unknown_headers = [
      {"x-anonsession-signature", TestCryptoHelper.sign_webhook(@secret, now, body)},
      {"x-anonsession-event", "principal.unknown"}
    ]

    assert {:error, %Error{status: 400, code: "unknown_webhook_event"}} =
             Webhook.verify_request(unknown_headers, body, @secret, now_sec: now)
  end

  test "handle_webhook dispatches specific and catch-all handlers and propagates errors" do
    now = 1_700_000_000
    body = Jason.encode!(%{"principal_ids" => ["prn_exp"]})

    headers = [
      {"x-anonsession-signature", TestCryptoHelper.sign_webhook(@secret, now, body)},
      {"x-anonsession-event", "principal.expired"}
    ]

    parent = self()

    assert {:ok, %WebhookEvent{type: "principal.expired"}} =
             Webhook.handle_webhook(
               headers,
               body,
               @secret,
               [
                 on_expired: fn ev -> send(parent, {:expired, ev.principal_ids}) end,
                 on_event: fn ev -> send(parent, {:all, ev.type}) end
               ],
               now_sec: now
             )

    assert_received {:expired, ["prn_exp"]}
    assert_received {:all, "principal.expired"}

    assert {:error, :db_down} =
             Webhook.handle_webhook(
               headers,
               body,
               @secret,
               [on_expired: fn _ev -> {:error, :db_down} end],
               now_sec: now
             )
  end
end
