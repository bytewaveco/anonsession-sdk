# frozen_string_literal: true

module AnonSession
  # Structured error raised by AnonSession HTTP clients, JWKS verification,
  # Proof-of-Work solving, claim flows, and webhook verification.
  #
  # @example Rescuing a structured AnonSession error
  #   begin
  #     server.verify_token(token)
  #   rescue AnonSession::Error => e
  #     puts "Failed (#{e.status} #{e.code}): #{e.message}"
  #   end
  class Error < StandardError
    # HTTP status code associated with the failure (e.g. `401`, `403`, `409`, `429`, `501`).
    #
    # @return [Integer]
    attr_reader :status

    # Machine-readable AnonSession error code (e.g. `"token_expired"`, `"challenge_required"`).
    #
    # @return [String]
    attr_reader :code

    # Human-readable error message describing the failure.
    #
    # @return [String]
    attr_reader :message

    # Upstream `X-Request-Id` correlation header when returned by the API, or `nil`.
    #
    # @return [String, nil]
    attr_reader :request_id

    # Parsed `Retry-After` delay in seconds (or raw header value) when returned on `429`/`503`, or `nil`.
    #
    # @return [Integer, String, nil]
    attr_reader :retry_after

    # Creates a new structured {AnonSession::Error}.
    #
    # @param status [Integer] HTTP status code associated with the error.
    # @param code [String] Machine-readable AnonSession error code.
    # @param message [String] Human-readable description of the failure.
    # @param request_id [String, nil] Optional upstream request correlation ID.
    # @param retry_after [Integer, String, nil] Optional `Retry-After` backoff hint.
    def initialize(status:, code:, message:, request_id: nil, retry_after: nil)
      @status = status.to_i
      @code = code.to_s
      @message = message.to_s
      @request_id = request_id
      @retry_after = retry_after
      super(@message)
    end

    # Returns a concise diagnostic representation including status, code, and message.
    #
    # @return [String]
    def inspect
      parts = ["status=#{@status}", "code=#{@code.inspect}", "message=#{@message.inspect}"]
      parts << "request_id=#{@request_id.inspect}" if @request_id
      parts << "retry_after=#{@retry_after.inspect}" if @retry_after
      "#<#{self.class} #{parts.join(" ")}>"
    end
  end
end
