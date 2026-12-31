defmodule AnonSession.Webhook do
  @moduledoc """
  Constant-time HMAC-SHA256 verification and typed dispatch for incoming AnonSession
  webhooks (`X-AnonSession-Signature`, `X-AnonSession-Event`, `X-AnonSession-Delivery`).
  """

  alias AnonSession.Error
  alias AnonSession.Http
  alias AnonSession.Policy
  alias AnonSession.WebhookEvent

  @default_tolerance_sec 300

  @type handler_fn :: (WebhookEvent.t() -> term())
  @type handlers :: keyword(handler_fn()) | %{optional(atom()) => handler_fn()}

  @doc """
  Verifies an `X-AnonSession-Signature: t=<unix>,v1=<hex>` header using constant-time
  HMAC-SHA256 over `"\#{timestamp}.\#{raw_body}"` and enforces the replay window.

  ## Options

  - `:tolerance_sec` — maximum allowed timestamp drift in seconds (default: `300`).
  - `:now_sec` — override current Unix timestamp in seconds (for deterministic tests).
  """
  @spec verify_signature(String.t(), String.t(), binary(), keyword()) :: boolean()
  def verify_signature(secret, signature_header, raw_body, opts \\ [])

  def verify_signature(secret, signature_header, raw_body, opts)
      when is_binary(secret) and is_binary(signature_header) and is_binary(raw_body) do
    tolerance = Keyword.get(opts, :tolerance_sec, @default_tolerance_sec)
    now_sec = Keyword.get(opts, :now_sec, System.system_time(:second))

    case parse_signature_header(signature_header) do
      {:ok, timestamp, sig_hex} ->
        if Policy.webhook_timestamp_valid?(timestamp, now_sec, tolerance) do
          signed_payload = Integer.to_string(timestamp) <> "." <> raw_body
          mac = :crypto.mac(:hmac, :sha256, secret, signed_payload)
          expected_hex = Base.encode16(mac, case: :lower)
          secure_compare(expected_hex, String.downcase(sig_hex))
        else
          false
        end

      :error ->
        false
    end
  end

  def verify_signature(_secret, _signature_header, _raw_body, _opts), do: false

  @doc """
  Verifies an incoming webhook request's signature, event header, and JSON body,
  returning a typed `AnonSession.WebhookEvent` struct.
  """
  @spec verify_request(Http.headers_input(), binary(), String.t(), keyword()) ::
          {:ok, WebhookEvent.t()} | {:error, Error.t()}
  def verify_request(headers, raw_body, secret, opts \\ []) when is_binary(raw_body) do
    sig = Http.get_header(headers, "x-anonsession-signature") || ""
    event_type = Http.get_header(headers, "x-anonsession-event") || ""
    delivery_id = Http.get_header(headers, "x-anonsession-delivery")

    if verify_signature(secret, sig, raw_body, opts) do
      decode_webhook_event(event_type, delivery_id, raw_body)
    else
      {:error,
       Error.new(
         401,
         "invalid_webhook_signature",
         "X-AnonSession-Signature verification failed"
       )}
    end
  end

  @doc """
  Verifies an incoming webhook request and dispatches the resulting
  `AnonSession.WebhookEvent` to matching typed callbacks.

  Supported handler keys: `:on_promoted`, `:on_merged`, `:on_expired`, and `:on_event`.
  If a callback returns `{:error, reason}`, dispatch stops and returns `{:error, reason}`.
  """
  @spec handle_webhook(Http.headers_input(), binary(), String.t(), handlers(), keyword()) ::
          {:ok, WebhookEvent.t()} | {:error, term()}
  def handle_webhook(headers, raw_body, secret, handlers, opts \\ []) do
    with {:ok, event} <- verify_request(headers, raw_body, secret, opts),
         :ok <- dispatch_specific(event, handlers),
         :ok <- dispatch_callback(get_handler(handlers, :on_event), event) do
      {:ok, event}
    end
  end

  defp dispatch_specific(%WebhookEvent{type: "principal.promoted"} = event, handlers) do
    dispatch_callback(get_handler(handlers, :on_promoted), event)
  end

  defp dispatch_specific(%WebhookEvent{type: "principal.merged"} = event, handlers) do
    dispatch_callback(get_handler(handlers, :on_merged), event)
  end

  defp dispatch_specific(%WebhookEvent{type: "principal.expired"} = event, handlers) do
    dispatch_callback(get_handler(handlers, :on_expired), event)
  end

  defp dispatch_specific(_event, _handlers), do: :ok

  defp dispatch_callback(nil, _event), do: :ok

  defp dispatch_callback(fun, event) when is_function(fun, 1) do
    case fun.(event) do
      {:error, reason} -> {:error, reason}
      _ -> :ok
    end
  end

  defp get_handler(handlers, key) when is_list(handlers), do: Keyword.get(handlers, key)
  defp get_handler(handlers, key) when is_map(handlers), do: Map.get(handlers, key)
  defp get_handler(_, _), do: nil

  defp decode_webhook_event(event_type, delivery_id, raw_body) do
    case Jason.decode(raw_body) do
      {:ok, parsed} when is_map(parsed) ->
        build_event(event_type, delivery_id, parsed)

      _ ->
        {:error,
         Error.new(400, "invalid_webhook_payload", "Webhook body must be a valid JSON object")}
    end
  end

  defp build_event("principal.expired", delivery_id, parsed) do
    raw_ids = Map.get(parsed, "principal_ids")

    principal_ids =
      if is_list(raw_ids) do
        Enum.filter(raw_ids, &is_binary/1)
      else
        []
      end

    {:ok,
     %WebhookEvent{
       type: "principal.expired",
       delivery_id: delivery_id,
       principal_ids: principal_ids,
       raw: parsed
     }}
  end

  defp build_event(event_type, delivery_id, parsed)
       when event_type in ["principal.promoted", "principal.merged"] do
    principal_id = Map.get(parsed, "principal_id")
    provider = Map.get(parsed, "provider")
    user_id = Map.get(parsed, "provider_user_id")

    valid_core = Enum.all?([principal_id, provider, user_id], &non_empty_string?/1)

    if not valid_core do
      {:error,
       Error.new(400, "invalid_webhook_payload", "Malformed #{event_type} webhook payload")}
    else
      context_json =
        case Map.get(parsed, "context_json") do
          s when is_binary(s) -> s
          _ -> "{}"
        end

      merged_from =
        case Map.get(parsed, "merged_from_principal_id") do
          s when is_binary(s) and s != "" -> s
          _ -> nil
        end

      should_write = Map.get(parsed, "should_write_external_id") == true

      if event_type == "principal.merged" and is_nil(merged_from) do
        {:error,
         Error.new(
           400,
           "invalid_webhook_payload",
           "principal.merged payload missing merged_from_principal_id"
         )}
      else
        {:ok,
         %WebhookEvent{
           type: event_type,
           delivery_id: delivery_id,
           principal_id: principal_id,
           merged_from_principal_id: merged_from,
           provider: provider,
           user_id: user_id,
           context: Http.parse_context_json(context_json),
           should_write_external_id: should_write,
           raw: parsed
         }}
      end
    end
  end

  defp build_event(event_type, _delivery_id, _parsed) do
    label = if event_type == "", do: "(missing)", else: event_type
    msg = "Unsupported X-AnonSession-Event header: #{label}"
    {:error, Error.new(400, "unknown_webhook_event", msg)}
  end

  defp parse_signature_header(header) do
    {timestamp, sig_hex} =
      header
      |> String.split(",")
      |> Enum.reduce({nil, nil}, fn part, {ts, sig} ->
        trimmed = String.trim(part)

        cond do
          String.starts_with?(trimmed, "t=") ->
            case Integer.parse(String.slice(trimmed, 2, byte_size(trimmed))) do
              {parsed, ""} -> {parsed, sig}
              _ -> {ts, sig}
            end

          String.starts_with?(trimmed, "v1=") ->
            val = String.slice(trimmed, 3, byte_size(trimmed))
            if val != "", do: {ts, val}, else: {ts, sig}

          true ->
            {ts, sig}
        end
      end)

    if is_integer(timestamp) and is_binary(sig_hex) and sig_hex != "" do
      {:ok, timestamp, sig_hex}
    else
      :error
    end
  end

  defp non_empty_string?(val), do: is_binary(val) and val != ""

  defp secure_compare(a, b) when is_binary(a) and is_binary(b) do
    if byte_size(a) == byte_size(b) do
      if Code.ensure_loaded?(:crypto) and function_exported?(:crypto, :hash_equals, 2) do
        :crypto.hash_equals(a, b)
      else
        constant_time_equal(a, b, 0)
      end
    else
      false
    end
  end

  defp secure_compare(_a, _b), do: false

  defp constant_time_equal(<<x, rest_a::binary>>, <<y, rest_b::binary>>, acc) do
    constant_time_equal(rest_a, rest_b, Bitwise.bor(acc, Bitwise.bxor(x, y)))
  end

  defp constant_time_equal(<<>>, <<>>, acc), do: acc == 0
end
