defmodule AnonSession.HandoffSession do
  @moduledoc """
  Active PKCE cross-context claim handoff returned by `AnonSession.Client.start_handoff/1`.
  """

  defstruct [
    :handoff_id,
    :claim_code,
    :handoff_secret,
    :expires_at
  ]

  @type t :: %__MODULE__{
          handoff_id: String.t() | nil,
          claim_code: String.t() | nil,
          handoff_secret: String.t() | nil,
          expires_at: integer() | nil
        }
end
