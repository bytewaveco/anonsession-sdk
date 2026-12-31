defmodule AnonSession.Http do
  @moduledoc """
  Stateless HTTP transport helpers, Req-backed default client with finite timeouts,
  header normalization, cookie parsing, and API error envelope decoding.

  The default transport uses `Req` with explicit finite timeouts (`10_000ms` connect,
  `30_000ms` receive), `decode_body: false`, `retry: false`, and zero implicit cookie
  persistence across requests.
  """

  alias AnonSession.Error

  @default_connect_timeout_ms 10_000
  @default_receive_timeout_ms 30_000

  @type header :: {String.t(), String.t()}
  @type headers_input :: [header()] | map() | nil

  @type request_map :: %{
          method: :get | :post | :patch | :put | :delete,
          url: String.t(),
          headers: [header()],
          body: binary() | nil
        }

  @type response_map :: %{
          status: integer(),
          headers: headers_input(),
          body: binary()
        }

  @type http_client :: (request_map() -> {:ok, response_map()} | {:error, term()})

  @type api_response :: %{
          status: integer(),
          headers: [header()],
          data: term()
        }

  @doc """
  Returns the default TCP connect timeout in milliseconds (`10_000`).
  """
  @spec default_connect_timeout_ms() :: pos_integer()
  def default_connect_timeout_ms, do: @default_connect_timeout_ms

  @doc """
  Returns the default HTTP receive timeout in milliseconds (`30_000`).
  """
  @spec default_receive_timeout_ms() :: pos_integer()
  def default_receive_timeout_ms, do: @default_receive_timeout_ms

  @doc """
  Default stateless `Req`-backed HTTP transport with finite timeouts and controlled
  raw body handling.
  """
  @spec default_http_client(request_map()) :: {:ok, response_map()} | {:error, term()}
  def default_http_client(%{method: method, url: url, headers: headers, body: body}) do
    req =
      Req.new(
        method: method,
        url: url,
        headers: headers,
        body: body,
        decode_body: false,
        retry: false,
        receive_timeout: @default_receive_timeout_ms,
        connect_options: [timeout: @default_connect_timeout_ms]
      )

    case Req.request(req) do
      {:ok, %Req.Response{status: status, headers: resp_headers, body: resp_body}} ->
        raw_body =
          cond do
            is_binary(resp_body) -> resp_body
            is_list(resp_body) -> IO.iodata_to_binary(resp_body)
            is_nil(resp_body) -> ""
            true -> to_string(resp_body)
          end

        {:ok,
         %{
           status: status,
           headers: normalize_headers(resp_headers),
           body: raw_body
         }}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Sends an authenticated JSON HTTP request to the AnonSession API.
  """
  @spec request(
          String.t(),
          String.t(),
          :get | :post | :patch | :put | :delete,
          String.t(),
          keyword()
        ) :: {:ok, api_response()} | {:error, Error.t()}
  def request(base_url, api_key, method, path, opts \\ []) do
    http_client = Keyword.get(opts, :http_client, &default_http_client/1)
    body_term = Keyword.get(opts, :body)
    extra_headers = normalize_headers(Keyword.get(opts, :headers, []))
    url = normalize_base_url(base_url) <> path

    {encoded_body, content_headers} =
      case body_term do
        nil ->
          {nil, []}

        term ->
          {Jason.encode!(term), [{"content-type", "application/json"}]}
      end

    req_headers =
      [{"authorization", "Bearer " <> api_key}] ++ content_headers ++ extra_headers

    execute_raw(http_client, %{
      method: method,
      url: url,
      headers: req_headers,
      body: encoded_body
    })
  end

  @doc """
  Executes a raw HTTP request map through `http_client` and decodes JSON responses
  or structured `AnonSession.Error` envelopes.
  """
  @spec execute_raw(http_client(), request_map()) :: {:ok, api_response()} | {:error, Error.t()}
  def execute_raw(http_client, req_map) do
    case http_client.(req_map) do
      {:ok, %{status: status} = resp} ->
        headers = normalize_headers(Map.get(resp, :headers, []))
        raw_body = Map.get(resp, :body) || ""

        if status >= 200 and status < 300 do
          decode_success_body(status, headers, raw_body)
        else
          {:error, build_http_error(status, headers, raw_body)}
        end

      {:error, %Error{} = err} ->
        {:error, err}

      {:error, reason} ->
        {:error, Error.new(503, "network_error", "HTTP request failed: #{inspect(reason)}")}
    end
  end

  @doc """
  Normalizes a base URL by removing trailing slashes.
  """
  @spec normalize_base_url(String.t() | nil) :: String.t()
  def normalize_base_url(nil), do: AnonSession.default_base_url()
  def normalize_base_url(""), do: AnonSession.default_base_url()

  def normalize_base_url(url) when is_binary(url) do
    String.trim_trailing(url, "/")
  end

  @doc """
  Normalizes HTTP headers from a list of `{name, value}` tuples or a map
  (including `Req` 0.5 header maps) into a list of lowercase `{name, value}` tuples.
  """
  @spec normalize_headers(headers_input()) :: [header()]
  def normalize_headers(nil), do: []

  def normalize_headers(headers) when is_map(headers) do
    Enum.flat_map(headers, fn
      {k, vals} when is_list(vals) ->
        key = String.downcase(to_string(k))
        Enum.map(vals, fn v -> {key, to_string(v)} end)

      {k, v} ->
        [{String.downcase(to_string(k)), to_string(v)}]
    end)
  end

  def normalize_headers(headers) when is_list(headers) do
    Enum.map(headers, fn {k, v} ->
      {String.downcase(to_string(k)), to_string(v)}
    end)
  end

  @doc """
  Returns the first matching header value (case-insensitive), or `nil` when absent.
  """
  @spec get_header(headers_input(), String.t()) :: String.t() | nil
  def get_header(headers, name) when is_binary(name) do
    target = String.downcase(name)

    headers
    |> normalize_headers()
    |> Enum.find_value(fn
      {^target, value} -> value
      _ -> nil
    end)
  end

  @doc """
  Returns all values for a given header name (case-insensitive).
  """
  @spec get_all_headers(headers_input(), String.t()) :: [String.t()]
  def get_all_headers(headers, name) when is_binary(name) do
    target = String.downcase(name)

    headers
    |> normalize_headers()
    |> Enum.flat_map(fn
      {^target, value} -> [value]
      _ -> []
    end)
  end

  @doc """
  Extracts a named cookie value from incoming HTTP headers (`Cookie` header).
  Defaults to `"as_refresh"`.
  """
  @spec extract_cookie(headers_input(), String.t()) :: String.t() | nil
  def extract_cookie(headers, name \\ "as_refresh") when is_binary(name) do
    prefix = name <> "="

    headers
    |> get_all_headers("cookie")
    |> Enum.find_value(fn raw_cookie ->
      raw_cookie
      |> String.split(";")
      |> Enum.find_value(fn part ->
        trimmed = String.trim(part)

        if String.starts_with?(trimmed, prefix) do
          val = String.slice(trimmed, byte_size(prefix), byte_size(trimmed))
          if val != "", do: val, else: nil
        else
          nil
        end
      end)
    end)
  end

  @doc """
  Parses `Set-Cookie` headers for a named cookie (default `"as_refresh"`).

  Returns `{:set, value}`, `:delete` when cleared (`Max-Age=0` or empty value),
  or `:unchanged` when no matching `Set-Cookie` header is present.
  """
  @spec extract_set_cookie(headers_input(), String.t()) ::
          {:set, String.t()} | :delete | :unchanged
  def extract_set_cookie(headers, name \\ "as_refresh") when is_binary(name) do
    prefix = name <> "="

    headers
    |> get_all_headers("set-cookie")
    |> Enum.reduce(:unchanged, fn raw_header, acc ->
      parts = String.split(raw_header, ";")

      case parts do
        [pair | attrs] ->
          trimmed = String.trim(pair)

          if String.starts_with?(trimmed, prefix) do
            value = String.slice(trimmed, byte_size(prefix), byte_size(trimmed))
            cleared = value == "" or max_age_zero?(attrs)
            if cleared, do: :delete, else: {:set, value}
          else
            acc
          end

        _ ->
          acc
      end
    end)
  end

  @doc """
  Extracts a Bearer token from the `Authorization` header of incoming HTTP headers.
  """
  @spec extract_bearer(headers_input()) :: String.t() | nil
  def extract_bearer(headers) do
    case get_header(headers, "authorization") do
      nil ->
        nil

      auth ->
        case Regex.run(~r/^Bearer\s+(.+)$/i, String.trim(auth)) do
          [_, token] ->
            trimmed = String.trim(token)
            if trimmed == "", do: nil, else: trimmed

          _ ->
            nil
        end
    end
  end

  @doc """
  Parses a raw `context_json` string into a map, returning `%{}` on invalid or
  non-object JSON.
  """
  @spec parse_context_json(String.t() | nil) :: map()
  def parse_context_json(raw) when is_binary(raw) and raw != "" do
    case Jason.decode(raw) do
      {:ok, map} when is_map(map) -> map
      _ -> %{}
    end
  end

  def parse_context_json(_), do: %{}

  defp max_age_zero?(attrs) do
    Enum.any?(attrs, fn attr ->
      down = attr |> String.trim() |> String.downcase()
      down == "max-age=0" or String.starts_with?(down, "max-age=-")
    end)
  end

  defp decode_success_body(status, headers, "") do
    {:ok, %{status: status, headers: headers, data: nil}}
  end

  defp decode_success_body(status, headers, raw_body) do
    case Jason.decode(raw_body) do
      {:ok, parsed} ->
        {:ok, %{status: status, headers: headers, data: parsed}}

      {:error, reason} ->
        msg = "Failed to decode JSON response: #{inspect(reason)}"
        {:error, Error.new(502, "invalid_response", msg)}
    end
  end

  defp build_http_error(status, headers, raw_body) do
    {code, msg} = parse_error_envelope(status, raw_body)
    request_id = get_header(headers, "x-request-id")
    retry_after = parse_retry_after(get_header(headers, "retry-after"))
    Error.new(status, code, msg, request_id: request_id, retry_after: retry_after)
  end

  defp parse_error_envelope(status, raw_body) do
    fallback_code = "http_#{status}"

    fallback_msg =
      if raw_body != "", do: raw_body, else: "Request failed with status #{status}"

    case Jason.decode(raw_body) do
      {:ok, map} when is_map(map) ->
        nested = Map.get(map, "error")
        nested_map = if is_map(nested), do: nested, else: %{}

        code =
          first_non_empty_string([
            Map.get(nested_map, "code"),
            Map.get(map, "code"),
            fallback_code
          ])

        msg =
          first_non_empty_string([
            Map.get(nested_map, "message"),
            Map.get(map, "message"),
            fallback_msg
          ])

        {code, msg}

      _ ->
        {fallback_code, fallback_msg}
    end
  end

  defp first_non_empty_string(candidates) do
    Enum.find(candidates, fn val -> is_binary(val) and val != "" end) || ""
  end

  defp parse_retry_after(nil), do: nil

  defp parse_retry_after(value) when is_binary(value) do
    case Integer.parse(String.trim(value)) do
      {secs, ""} when secs >= 0 -> secs
      _ -> nil
    end
  end
end
