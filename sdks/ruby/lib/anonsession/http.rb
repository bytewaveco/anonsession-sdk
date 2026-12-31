# frozen_string_literal: true

require "json"
require "net/http"
require "time"
require "uri"
require_relative "error"
require_relative "policy"

module AnonSession
  # Default hosted AnonSession API base URL.
  #
  # @return [String]
  DEFAULT_BASE_URL = "https://api.anonsession.com"

  # Default TCP connection open timeout in seconds for SDK-created HTTP clients.
  #
  # @return [Integer]
  DEFAULT_OPEN_TIMEOUT = 10

  # Default HTTP read timeout in seconds for SDK-created HTTP clients.
  #
  # @return [Integer]
  DEFAULT_READ_TIMEOUT = 30

  # Per-client, thread-safe cookie jar strictly scoped to the `as_refresh` cookie.
  #
  # Used exclusively by `transport: "cookie"` {Client} instances. Server and bearer clients
  # never instantiate or share a cookie jar.
  class CookieJar
    # Creates an empty {CookieJar}.
    def initialize
      @mutex = Mutex.new
      @refresh_cookie = nil
    end

    # Returns the stored `as_refresh` cookie value, or `nil` when absent.
    #
    # @return [String, nil]
    def refresh_cookie
      @mutex.synchronize { @refresh_cookie }
    end

    # Formats the stored `as_refresh` cookie as an outgoing `Cookie` header value, or `nil`.
    #
    # @return [String, nil]
    def cookie_header
      val = refresh_cookie
      return nil if val.nil? || val.empty?

      "as_refresh=#{val}"
    end

    # Clears the stored `as_refresh` cookie.
    #
    # @return [void]
    def clear
      @mutex.synchronize { @refresh_cookie = nil }
      nil
    end

    # Sets or clears the stored `as_refresh` cookie value directly.
    #
    # @param value [String, nil] Cookie value to store, or `nil`/empty string to clear.
    # @return [void]
    def set_refresh_cookie(value)
      @mutex.synchronize do
        @refresh_cookie = value.nil? || value.empty? ? nil : value.to_s
      end
      nil
    end

    # Parses one or more `Set-Cookie` response header values and extracts any update strictly for
    # the `as_refresh` cookie.
    #
    # Unrelated cookies are ignored via {Policy.safe_cookie_forward?}. Returns `[present, value]`
    # where `present` is `true` when `as_refresh` appeared in `Set-Cookie` (`value` is `nil` when
    # cleared via empty value, `Max-Age <= 0`, or past `Expires`), or `[false, nil]` when absent.
    #
    # @param set_cookie_headers [Array<String>, String, nil] `Set-Cookie` header value(s).
    # @return [Array(Boolean, String, nil)] Two-element array `[present, value]`.
    def self.extract_refresh_cookie_update(set_cookie_headers)
      return [false, nil] if set_cookie_headers.nil?

      headers = set_cookie_headers.is_a?(Array) ? set_cookie_headers : [set_cookie_headers]
      present = false
      value = nil

      headers.each do |raw|
        next unless raw.is_a?(String) && !raw.empty?

        parts = raw.split(";")
        first = parts.shift.to_s.strip
        eq_idx = first.index("=")
        next unless eq_idx

        name = first[0...eq_idx].strip
        next unless Policy.safe_cookie_forward?(name)

        present = true
        parsed_val = first[(eq_idx + 1)..].to_s.strip
        expired = parsed_val.empty? || cookie_expired?(parts)
        value = expired ? nil : parsed_val
      end

      [present, value]
    end

    # Updates the jar from one or more `Set-Cookie` response header values.
    #
    # Unrelated cookies are ignored via {Policy.safe_cookie_forward?}. Empty values,
    # `Max-Age <= 0`, or past `Expires` directives clear the stored cookie.
    #
    # @param set_cookie_headers [Array<String>, String, nil] `Set-Cookie` header value(s).
    # @return [void]
    def update_from_set_cookie(set_cookie_headers)
      present, value = self.class.extract_refresh_cookie_update(set_cookie_headers)
      set_refresh_cookie(value) if present
      nil
    end

    def self.cookie_expired?(attributes)
      attributes.each do |attr|
        key, val = attr.split("=", 2)
        next unless key

        down = key.strip.downcase
        if down == "max-age" && val
          return true if val.strip.to_i <= 0
        elsif down == "expires" && val
          begin
            return true if Time.httpdate(val.strip) <= Time.now
          rescue ArgumentError
            # Ignore unparseable Expires directives
          end
        end
      end
      false
    end
    private_class_method :cookie_expired?
  end

  # Utility methods for extracting headers, Bearer tokens, and cookies from Rack/Rails/Net::HTTP inputs.
  module HttpHelpers
    module_function

    # Reads all values for an HTTP header name from a Hash (including Rack `env` hashes)
    # or request-like object responding to `#headers` or `#env`.
    #
    # @param headers_or_request [Hash, Object, nil] HTTP headers hash, Rack env, or request object.
    # @param name [String] Header name (case-insensitive, e.g. `"Authorization"`, `"Cookie"`).
    # @return [Array<String>] Matching header values (may be empty).
    def header_values(headers_or_request, name)
      return [] if headers_or_request.nil?

      source = unwrap_headers(headers_or_request)
      return [] if source.nil?

      target_down = name.downcase
      rack_key = "HTTP_#{name.upcase.tr("-", "_")}"

      if source.respond_to?(:get_fields)
        fields = source.get_fields(name)
        return Array(fields).map(&:to_s) if fields
      end

      if source.is_a?(Hash)
        values = []
        source.each do |k, v|
          next if v.nil?

          key_str = k.to_s
          if key_str.casecmp?(target_down) || key_str == rack_key
            if v.is_a?(Array)
              v.each { |item| values << item.to_s unless item.nil? }
            else
              values << v.to_s
            end
          end
        end
        return values
      end

      if source.respond_to?(:[])
        val = source[name] || source[target_down] || source[rack_key]
        return val.nil? ? [] : Array(val).map(&:to_s)
      end

      []
    end

    # Reads the first value for an HTTP header name, or `nil` when absent.
    #
    # @param headers_or_request [Hash, Object, nil] HTTP headers hash, Rack env, or request object.
    # @param name [String] Header name (case-insensitive).
    # @return [String, nil] First matching header value, or `nil`.
    def first_header(headers_or_request, name)
      vals = header_values(headers_or_request, name)
      vals.empty? ? nil : vals.first
    end

    # Extracts a named cookie value from incoming HTTP headers (defaults to `"as_refresh"`).
    #
    # @param headers [Hash, Object, nil] Incoming HTTP headers or Rack env.
    # @param name [String] Cookie name to look up (default: `"as_refresh"`).
    # @return [String, nil] Cookie value when found, or `nil`.
    def extract_cookie_from_headers(headers, name = "as_refresh")
      cookie_name = name.nil? || name.empty? ? "as_refresh" : name
      prefix = "#{cookie_name}="

      header_values(headers, "Cookie").each do |raw_cookie|
        raw_cookie.split(";").each do |part|
          trimmed = part.strip
          return trimmed[prefix.length..] if trimmed.start_with?(prefix)
        end
      end

      nil
    end

    # Extracts a named cookie value from a request object (`#headers`, `#env`, or Hash).
    #
    # @param request [Object, Hash, nil] Incoming HTTP request.
    # @param name [String] Cookie name to look up (default: `"as_refresh"`).
    # @return [String, nil] Cookie value when found, or `nil`.
    def extract_cookie_from_request(request, name = "as_refresh")
      extract_cookie_from_headers(request, name)
    end

    # Extracts a Bearer token from the `Authorization` header of incoming HTTP headers.
    #
    # @param headers [Hash, Object, nil] Incoming HTTP headers or Rack env.
    # @return [String, nil] Trimmed Bearer token string, or `nil` when missing or not Bearer.
    def extract_bearer_from_headers(headers)
      auth = first_header(headers, "Authorization")
      return nil if auth.nil?

      match = /\ABearer[ \t]+(.+)\z/i.match(auth.strip)
      return nil unless match

      token = match[1].strip
      token.empty? ? nil : token
    end

    # Extracts a Bearer token from the `Authorization` header of a request object.
    #
    # @param request [Object, Hash, nil] Incoming HTTP request.
    # @return [String, nil] Trimmed Bearer token string, or `nil`.
    def extract_bearer_from_request(request)
      extract_bearer_from_headers(request)
    end

    # Unwraps a request object into its headers hash or Rack env when applicable.
    #
    # @param headers_or_request [Hash, Object] Candidate headers or request.
    # @return [Hash, Object]
    # @api private
    def unwrap_headers(headers_or_request)
      return headers_or_request if headers_or_request.is_a?(Hash)
      return headers_or_request.headers if headers_or_request.respond_to?(:headers) && !headers_or_request.headers.nil?
      return headers_or_request.env if headers_or_request.respond_to?(:env) && !headers_or_request.env.nil?

      headers_or_request
    end
  end

  # Authenticated, thread-safe HTTP client used internally by {Client} and {Server}.
  #
  # Enforces finite open/read timeouts and strict cookie isolation: cookies are NEVER stored
  # or forwarded unless `persist_cookies: true` is explicitly enabled (only for `transport: "cookie"`
  # {Client} instances).
  class HttpClient
    # Normalized AnonSession API base URL without a trailing slash.
    #
    # @return [String]
    attr_reader :base_url

    # Per-client {CookieJar} when `persist_cookies: true`, otherwise `nil`.
    #
    # @return [CookieJar, nil]
    attr_reader :cookie_jar

    # Creates an authenticated {HttpClient}.
    #
    # @param api_key [String] Publishable (`pk_...`) or secret (`sk_...`) API key.
    # @param base_url [String, nil] AnonSession API base URL (default: {DEFAULT_BASE_URL}).
    # @param persist_cookies [Boolean] Whether to retain/send `as_refresh` in a per-client cookie jar (default: `false`).
    # @param open_timeout [Numeric] TCP open timeout in seconds (default: `10`).
    # @param read_timeout [Numeric] HTTP read timeout in seconds (default: `30`).
    def initialize(
      api_key:,
      base_url: DEFAULT_BASE_URL,
      persist_cookies: false,
      open_timeout: DEFAULT_OPEN_TIMEOUT,
      read_timeout: DEFAULT_READ_TIMEOUT
    )
      resolved_base = base_url.nil? || base_url.empty? ? DEFAULT_BASE_URL : base_url
      @base_url = resolved_base.sub(%r{/+\z}, "")
      @api_key = api_key.to_s
      @persist_cookies = persist_cookies == true
      @cookie_jar = @persist_cookies ? CookieJar.new : nil
      @open_timeout = open_timeout
      @read_timeout = read_timeout
    end

    # Sends an authenticated JSON HTTP request to the AnonSession API.
    #
    # @param method [String] HTTP method (`"GET"`, `"POST"`, `"PATCH"`, `"DELETE"`).
    # @param path [String] Request path relative to {#base_url} (e.g. `"/v1/sessions"`).
    # @param body [Object, nil] Optional JSON-serializable request body.
    # @param extra_headers [Hash, nil] Optional additional headers (note: `Cookie` is never forwarded from server calls).
    # @return [Hash] Result hash with `:data` (parsed JSON or `nil`), `:headers` (Hash of lowercased header names to Arrays), and `:set_cookie` (`String` or `nil`).
    # @raise [AnonSession::Error] On network, timeout, HTTP error status, or invalid JSON response.
    def request(method, path, body: nil, extra_headers: nil)
      url = "#{@base_url}#{path}"
      raw_request(method, url, body: body, extra_headers: extra_headers, include_auth: true)
    end

    # Sends a JSON HTTP request to an arbitrary URL (such as a host-backend `mint_endpoint`),
    # without sending the publishable/secret key in `Authorization`.
    #
    # @param method [String] HTTP method.
    # @param url [String] Full target URL.
    # @param body [Object, nil] Optional JSON-serializable body.
    # @param extra_headers [Hash, nil] Optional additional headers.
    # @return [Hash] Result hash with `:data`, `:headers`, and `:set_cookie`.
    # @raise [AnonSession::Error] On network, timeout, HTTP error status, or invalid JSON response.
    def request_url(method, url, body: nil, extra_headers: nil)
      raw_request(method, url, body: body, extra_headers: extra_headers, include_auth: false)
    end

    # Performs an unauthenticated HTTP GET request (used by {JwksVerifier} for `/.well-known/jwks.json`).
    #
    # Never sends or persists cookies.
    #
    # @param url [String] Full URL to fetch.
    # @param accept [String] `Accept` header value.
    # @return [Hash] Result hash with `:status`, `:body`, and `:headers`.
    # @raise [AnonSession::Error] On network or timeout errors.
    def get_raw(url, accept: "application/jwk-set+json, application/json")
      uri = parse_uri(url)
      req = Net::HTTP::Get.new(uri)
      req["Accept"] = accept

      response = execute_http(uri, req)
      {
        status: response.code.to_i,
        body: response.body.to_s,
        headers: normalize_response_headers(response)
      }
    end

    private

    def raw_request(method, url, body:, extra_headers:, include_auth:)
      uri = parse_uri(url)
      req = build_net_http_request(method, uri)

      cookie_override = false
      if extra_headers.is_a?(Hash)
        extra_headers.each do |k, v|
          key = k.to_s
          cookie_override = true if key.casecmp?("cookie")
          next if v.nil?

          req[key] = v.to_s
        end
      end

      req["Authorization"] = "Bearer #{@api_key}" if include_auth
      req["Accept"] = "application/json"

      if @persist_cookies && @cookie_jar
        if !cookie_override && !req["Cookie"]
          cookie_hdr = @cookie_jar.cookie_header
          req["Cookie"] = cookie_hdr if cookie_hdr
        end
      else
        req.delete("Cookie")
      end

      unless body.nil?
        req["Content-Type"] = "application/json"
        req.body = JSON.generate(body)
      end

      response = execute_http(uri, req)
      headers = normalize_response_headers(response)
      set_cookies = headers["set-cookie"] || []
      refresh_cookie_present, refresh_cookie = if @persist_cookies
                                                 CookieJar.extract_refresh_cookie_update(set_cookies)
                                               else
                                                 [false, nil]
                                               end

      status = response.code.to_i
      raw_body = response.body.to_s
      parsed = parse_json_body(raw_body)

      if status < 200 || status >= 300
        code, message = read_error_details(parsed, status, raw_body)
        request_id = headers["x-request-id"]&.first
        retry_after = parse_retry_after(headers["retry-after"]&.first)
        raise Error.new(
          status: status,
          code: code,
          message: message,
          request_id: request_id,
          retry_after: retry_after
        )
      end

      {
        data: parsed,
        headers: headers,
        set_cookie: set_cookies.first,
        refresh_cookie: refresh_cookie,
        refresh_cookie_present: refresh_cookie_present
      }
    end

    def parse_uri(url)
      uri = URI.parse(url)
      unless uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)
        raise Error.new(status: 400, code: "invalid_request", message: "Invalid HTTP URL: #{url}")
      end

      uri
    rescue URI::InvalidURIError => e
      raise Error.new(status: 400, code: "invalid_request", message: "Invalid URL: #{e.message}")
    end

    def build_net_http_request(method, uri)
      case method.to_s.upcase
      when "GET" then Net::HTTP::Get.new(uri)
      when "POST" then Net::HTTP::Post.new(uri)
      when "PATCH" then Net::HTTP::Patch.new(uri)
      when "PUT" then Net::HTTP::Put.new(uri)
      when "DELETE" then Net::HTTP::Delete.new(uri)
      else
        raise Error.new(status: 400, code: "invalid_request", message: "Unsupported HTTP method: #{method}")
      end
    end

    def execute_http(uri, req)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == "https")
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout
      http.start { |conn| conn.request(req) }
    rescue Timeout::Error, SocketError, IOError, SystemCallError, OpenSSL::SSL::SSLError => e
      raise Error.new(
        status: 503,
        code: "network_error",
        message: "AnonSession HTTP request failed: #{e.message}"
      )
    end

    def normalize_response_headers(response)
      out = {}
      response.each_capitalized do |k, _v|
        down = k.downcase
        fields = response.get_fields(k)
        out[down] = fields ? fields.map(&:to_s) : []
      end
      out
    end

    def parse_json_body(text)
      return nil if text.nil? || text.empty?

      JSON.parse(text)
    rescue JSON::ParserError
      nil
    end

    def read_error_details(parsed, status, fallback_text)
      if parsed.is_a?(Hash)
        err_obj = parsed["error"]
        code = if err_obj.is_a?(Hash)
                 err_obj["code"] || parsed["code"]
               elsif err_obj.is_a?(String) && !err_obj.empty?
                 err_obj
               else
                 parsed["code"]
               end
        message = if err_obj.is_a?(Hash)
                    err_obj["message"] || parsed["message"]
                  else
                    parsed["message"]
                  end
        code = "http_#{status}" if code.nil? || code.to_s.empty?
        if message.nil? || message.to_s.empty?
          message = fallback_text.empty? ? "Request failed with status #{status}" : fallback_text
        end
        return [code.to_s, message.to_s]
      end

      msg = fallback_text.empty? ? "Request failed with status #{status}" : fallback_text
      ["http_#{status}", msg]
    end

    def parse_retry_after(value)
      return nil if value.nil? || value.strip.empty?

      trimmed = value.strip
      return trimmed.to_i if /\A\d+\z/.match?(trimmed)

      trimmed
    end
  end
end
