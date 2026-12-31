defmodule AnonSession.ClaimResult do
  @moduledoc """
  Normalized result returned by `AnonSession.Server.claim/2` after atomically
  promoting or merging an anonymous principal into an authenticated account.
  """

  defstruct [
    :outcome,
    :principal_id,
    :merged_from_principal_id,
    :provider,
    :user_id,
    :clear_cookie_header,
    context: %{},
    should_write_external_id: false,
    idempotent_replay: false,
    raw: %{}
  ]

  @type t :: %__MODULE__{
          outcome: String.t() | nil,
          principal_id: String.t() | nil,
          merged_from_principal_id: String.t() | nil,
          provider: String.t() | nil,
          user_id: String.t() | nil,
          context: map(),
          should_write_external_id: boolean(),
          idempotent_replay: boolean(),
          clear_cookie_header: String.t() | nil,
          raw: map()
        }
end
