defmodule AnonSession.MixProject do
  use Mix.Project

  @version "0.3.2"
  @source_url "https://github.com/bytewaveco/anonsession-sdk"

  def project do
    [
      app: :anonsession,
      version: @version,
      elixir: "~> 1.15",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      description: description(),
      package: package(),
      docs: docs(),
      source_url: @source_url,
      homepage_url: "https://anonsession.com/docs/"
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto]
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      {:req, "~> 0.5"},
      {:jason, "~> 1.4"},
      {:ex_doc, "~> 0.34", only: :dev, runtime: false}
    ]
  end

  defp description do
    "Official Elixir SDK for AnonSession: provider-agnostic anonymous sessions, zero-hop local JWKS verification, and progressive account upgrades."
  end

  defp package do
    [
      name: "anonsession",
      licenses: ["MIT"],
      maintainers: ["Bytewave"],
      files: ~w(lib .formatter.exs mix.exs README.md LICENSE),
      links: %{
        "GitHub" => @source_url,
        "Docs" => "https://anonsession.com/docs/"
      }
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: ["README.md", "LICENSE"],
      source_url: @source_url,
      source_ref: "v#{@version}",
      groups_for_modules: [
        "Core Clients": [
          AnonSession,
          AnonSession.Server,
          AnonSession.Client,
          AnonSession.JwksVerifier
        ],
        "Protocol & Security": [
          AnonSession.Policy,
          AnonSession.Pow,
          AnonSession.Webhook,
          AnonSession.Http
        ],
        "Data Types & Errors": [
          AnonSession.Error,
          AnonSession.Principal,
          AnonSession.SessionResult,
          AnonSession.VerifiedSession,
          AnonSession.ResolveResult,
          AnonSession.ClaimResult,
          AnonSession.HandoffSession,
          AnonSession.WebhookEvent
        ]
      ]
    ]
  end
end
