# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path("../lib", __dir__)

require "minitest/autorun"
require "json"
require "openssl"
require "webrick"
require "anonsession"

module TestHelpers
  # WEBrick servlet supporting GET, POST, PATCH, PUT, and DELETE for local mock testing.
  class MockServlet < WEBrick::HTTPServlet::AbstractServlet
    def initialize(server, handler)
      super(server)
      @handler = handler
    end

    def service(req, res)
      @handler.call(req, res)
    end
  end

  # Starts a quiet local WEBrick HTTP server bound to 127.0.0.1 on an ephemeral port,
  # mounts `handler` (`->(req, res) { ... }`), yields the base URL (`http://127.0.0.1:<port>`),
  # and shuts down cleanly afterward.
  def with_mock_server(handler)
    logger = WEBrick::Log.new(File::NULL, WEBrick::Log::FATAL)
    server = WEBrick::HTTPServer.new(
      BindAddress: "127.0.0.1",
      Port: 0,
      Logger: logger,
      AccessLog: []
    )
    server.mount("/", MockServlet, handler)

    port = server.config[:Port]
    thread = Thread.new { server.start }
    begin
      yield "http://127.0.0.1:#{port}"
    ensure
      server.shutdown
      thread.join(5)
    end
  end

  # Generates a real EC P-256 keypair, returning [JwkKey, signer_lambda].
  def generate_es256_key(kid:)
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    pub_bytes = ec.public_key.to_bn.to_s(2)
    raise "Unexpected uncompressed EC point" unless pub_bytes.bytesize == 65 && pub_bytes.getbyte(0) == 4

    x = pub_bytes.byteslice(1, 32)
    y = pub_bytes.byteslice(33, 32)

    jwk = AnonSession::JwkKey.new(
      kty: "EC",
      kid: kid,
      alg: "ES256",
      use: "sig",
      crv: "P-256",
      x: AnonSession::Jwks.base64url_encode(x),
      y: AnonSession::Jwks.base64url_encode(y)
    )

    signer = lambda do |signing_input|
      der_sig = ec.sign(OpenSSL::Digest.new("SHA256"), signing_input)
      asn1 = OpenSSL::ASN1.decode(der_sig)
      r = asn1.value[0].value.to_s(2).rjust(32, "\x00".b)
      s = asn1.value[1].value.to_s(2).rjust(32, "\x00".b)
      r + s
    end

    [jwk, signer]
  end

  # Generates a real RSA 2048-bit keypair, returning [JwkKey, signer_lambda].
  def generate_rs256_key(kid:)
    rsa = OpenSSL::PKey::RSA.generate(2048)
    jwk = AnonSession::JwkKey.new(
      kty: "RSA",
      kid: kid,
      alg: "RS256",
      use: "sig",
      n: AnonSession::Jwks.base64url_encode(rsa.n.to_s(2)),
      e: AnonSession::Jwks.base64url_encode(rsa.e.to_s(2))
    )

    signer = lambda do |signing_input|
      rsa.sign(OpenSSL::Digest.new("SHA256"), signing_input)
    end

    [jwk, signer]
  end

  # Encodes a JwkKey as a JSON-compatible Hash omitting nil fields.
  def jwk_to_h(jwk)
    jwk.to_h.each_with_object({}) do |(k, v), acc|
      acc[k.to_s] = v unless v.nil?
    end
  end

  # Builds a compact JWT string from header hash, payload hash, and a signing callable.
  def build_jwt(header:, payload:, signer:)
    h_b64 = AnonSession::Jwks.base64url_encode(JSON.generate(header))
    p_b64 = AnonSession::Jwks.base64url_encode(JSON.generate(payload))
    signing_input = "#{h_b64}.#{p_b64}"
    sig = signer.call(signing_input)
    "#{signing_input}.#{AnonSession::Jwks.base64url_encode(sig)}"
  end

  # Signs a webhook payload producing an X-AnonSession-Signature header value.
  def sign_webhook(secret:, timestamp:, raw_body:)
    mac = OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new("SHA256"), secret, "#{timestamp}.#{raw_body}")
    "t=#{timestamp},v1=#{mac}"
  end
end
