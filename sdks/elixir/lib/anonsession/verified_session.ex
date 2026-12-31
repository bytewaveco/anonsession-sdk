defmodule AnonSession.VerifiedSession do
  @moduledoc """
  Locally verified anonymous session extracted from an incoming Bearer JWT via cached JWKS.
  """

  defstruct [
    :principal_id,
    :expires_at,
    kind: :anonymous,
    is_anonymous: true,
    context: %{},
    claims: %{}
  ]

  @type t :: %__MODULE__{
          kind: :anonymous,
          principal_id: String.t() | nil,
          is_anonymous: true,
          context: map(),
          expires_at: integer() | nil,
          claims: map()
        }
end
