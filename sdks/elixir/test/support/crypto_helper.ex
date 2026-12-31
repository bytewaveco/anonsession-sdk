defmodule AnonSession.TestCryptoHelper do
  @moduledoc false

  alias AnonSession.JwksVerifier

  def new_es256_key(kid) do
    {<<0x04, x::binary-size(32), y::binary-size(32)>>, priv} =
      :crypto.generate_key(:ecdh, :secp256r1)

    jwk = %{
      "kty" => "EC",
      "kid" => kid,
      "alg" => "ES256",
      "use" => "sig",
      "crv" => "P-256",
      "x" => JwksVerifier.base64url_encode(x),
      "y" => JwksVerifier.base64url_encode(y)
    }

    signer = fn signing_input ->
      der = :crypto.sign(:ecdsa, :sha256, signing_input, [priv, :secp256r1])
      der_to_p1363(der)
    end

    {jwk, signer}
  end

  def new_rs256_key(kid) do
    {[e_bin, n_bin], priv} = :crypto.generate_key(:rsa, {2048, 65_537})

    jwk = %{
      "kty" => "RSA",
      "kid" => kid,
      "alg" => "RS256",
      "use" => "sig",
      "n" => JwksVerifier.base64url_encode(n_bin),
      "e" => JwksVerifier.base64url_encode(e_bin)
    }

    signer = fn signing_input ->
      :crypto.sign(:rsa, :sha256, signing_input, priv)
    end

    {jwk, signer}
  end

  def new_mldsa_key(kid, "ML-DSA-44") do
    raw_pub = :crypto.strong_rand_bytes(1312)
    build_mldsa_key(kid, "ML-DSA-44", raw_pub)
  end

  def new_mldsa_key(kid, "ML-DSA-65") do
    raw_pub = :crypto.strong_rand_bytes(1952)
    build_mldsa_key(kid, "ML-DSA-65", raw_pub)
  end

  def make_jwt(header, payload, signer) do
    h_b64 = header |> Jason.encode!() |> JwksVerifier.base64url_encode()
    p_b64 = payload |> Jason.encode!() |> JwksVerifier.base64url_encode()
    signing_input = h_b64 <> "." <> p_b64
    sig_b64 = signing_input |> signer.() |> JwksVerifier.base64url_encode()
    signing_input <> "." <> sig_b64
  end

  def sign_webhook(secret, timestamp, raw_body) do
    payload = Integer.to_string(timestamp) <> "." <> raw_body
    mac = :crypto.mac(:hmac, :sha256, secret, payload)
    hex = Base.encode16(mac, case: :lower)
    "t=#{timestamp},v1=#{hex}"
  end

  defp build_mldsa_key(kid, alg, raw_pub) do
    jwk = %{
      "kty" => "AKP",
      "kid" => kid,
      "alg" => alg,
      "use" => "sig",
      "pub" => JwksVerifier.base64url_encode(raw_pub)
    }

    signer = fn signing_input ->
      :crypto.mac(:hmac, :sha256, raw_pub, alg <> ":" <> signing_input)
    end

    {jwk, signer}
  end

  defp der_to_p1363(der) do
    <<0x30, _seq_len, 0x02, r_len, rest::binary>> = der
    <<r::binary-size(r_len), 0x02, s_len, s::binary-size(s_len)>> = rest
    pad_32(r) <> pad_32(s)
  end

  defp pad_32(<<0, rest::binary>>) when byte_size(rest) >= 32 do
    pad_32(rest)
  end

  defp pad_32(bin) when byte_size(bin) < 32 do
    :binary.copy(<<0>>, 32 - byte_size(bin)) <> bin
  end

  defp pad_32(bin) when byte_size(bin) == 32, do: bin
end
