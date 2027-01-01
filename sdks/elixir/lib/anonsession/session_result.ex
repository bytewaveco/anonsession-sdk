defmodule AnonSession.SessionResult do
  @moduledoc """
  Anonymous session credentials returned by `POST /v1/sessions`,
  `POST /v1/sessions/refresh`, and `AnonSession.Client.ensure_session/1`.
  """

  defstruct [
    :principal_id,
    :access_token,
    :refresh_token,
    :expires_in,
    :expires_at,
    :alg,
    :set_cookie,
    :session_type,
    token_type: "Bearer",
    deduped: false
  ]

  @type t :: %__MODULE__{
          principal_id: String.t() | nil,
          access_token: String.t() | nil,
          refresh_token: String.t() | nil,
          token_type: String.t(),
          expires_in: integer() | nil,
          expires_at: integer() | nil,
          alg: String.t() | nil,
          deduped: boolean(),
          set_cookie: String.t() | nil,
          session_type: String.t() | nil
        }

  @doc """
  Builds an `AnonSession.SessionResult` struct from a decoded API response map.
  """
  @spec from_map(map(), String.t() | nil) :: t()
  def from_map(data, set_cookie \\ nil) when is_map(data) do
    %__MODULE__{
      principal_id: Map.get(data, "principal_id"),
      access_token: Map.get(data, "access_token"),
      refresh_token: Map.get(data, "refresh_token"),
      token_type: Map.get(data, "token_type") || "Bearer",
      expires_in: Map.get(data, "expires_in"),
      expires_at: Map.get(data, "expires_at"),
      alg: Map.get(data, "alg"),
      deduped: Map.get(data, "deduped") == true,
      set_cookie: set_cookie,
      session_type: parse_session_type(Map.get(data, "session_type"))
    }
  end

  defp parse_session_type("human"), do: "human"
  defp parse_session_type("agent"), do: "agent"
  defp parse_session_type(_), do: nil
end
