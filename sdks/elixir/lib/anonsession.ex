defmodule AnonSession do
  @moduledoc """
  Official Elixir SDK for AnonSession.

  AnonSession provides provider-agnostic anonymous sessions and progressive account upgrades
  for Elixir/Phoenix backends, workers, CLIs, and autonomous agents:

  - `AnonSession.Server` — Zero-hop local JWKS verification, unified anonymous + authenticated
    session resolution, all four atomic claim flows, and signed webhook verification.
  - `AnonSession.Client` — Coalesced anonymous session lifecycle, automatic SHA-256
    Proof-of-Work solving, isolated cookie-jar or bearer transport, and PKCE claim handoffs.
  - `AnonSession.JwksVerifier` — Concurrent GenServer JWKS verifier supporting `ES256`,
    `RS256`, and RFC 9964 Post-Quantum `ML-DSA-44` / `ML-DSA-65`.
  - `AnonSession.Policy` — Pure security and lifecycle predicates shared across all SDKs.
  - `AnonSession.Pow` — Stateless SHA-256 leading-zero-bit Proof-of-Work solver.
  - `AnonSession.Webhook` — Constant-time HMAC-SHA256 webhook signature verification and dispatch.
  """

  @version "0.3.2"
  @default_base_url "https://api.anonsession.com"

  @doc """
  Returns the AnonSession Elixir SDK version string.
  """
  @spec version() :: String.t()
  def version, do: @version

  @doc """
  Returns the default hosted AnonSession API base URL.
  """
  @spec default_base_url() :: String.t()
  def default_base_url, do: @default_base_url
end
