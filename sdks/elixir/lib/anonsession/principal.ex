defmodule AnonSession.Principal do
  @moduledoc """
  Server-side principal record returned by `GET /v1/principals/:id` and
  `PATCH /v1/principals/:id/context`.
  """

  defstruct [
    :id,
    :project_id,
    :status,
    :merged_into_id,
    :context_json,
    :created_at,
    :last_seen_at,
    :expires_at,
    :claimed_at,
    :session_type
  ]

  @type t :: %__MODULE__{
          id: String.t() | nil,
          project_id: String.t() | nil,
          status: String.t() | nil,
          merged_into_id: String.t() | nil,
          context_json: String.t() | nil,
          created_at: integer() | nil,
          last_seen_at: integer() | nil,
          expires_at: integer() | nil,
          claimed_at: integer() | nil,
          session_type: String.t() | nil
        }

  @doc """
  Builds an `AnonSession.Principal` struct from a decoded JSON map.
  """
  @spec from_map(map()) :: t()
  def from_map(data) when is_map(data) do
    %__MODULE__{
      id: Map.get(data, "id"),
      project_id: Map.get(data, "project_id"),
      status: Map.get(data, "status"),
      merged_into_id: Map.get(data, "merged_into_id"),
      context_json: Map.get(data, "context_json", "{}"),
      created_at: Map.get(data, "created_at"),
      last_seen_at: Map.get(data, "last_seen_at"),
      expires_at: Map.get(data, "expires_at"),
      claimed_at: Map.get(data, "claimed_at"),
      session_type: parse_session_type(Map.get(data, "session_type"))
    }
  end

  defp parse_session_type("human"), do: "human"
  defp parse_session_type("agent"), do: "agent"
  defp parse_session_type(_), do: nil
end
