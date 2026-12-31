defmodule AnonSession.ResolveResult do
  @moduledoc """
  Unified session returned by `AnonSession.Server.resolve/3` and
  `AnonSession.Server.resolve_headers/3` representing either an authenticated user
  paired with its canonical `principal_id` or a locally verified anonymous session.
  """

  defstruct [
    :kind,
    :principal_id,
    :provider,
    :user_id,
    :org_id,
    :email,
    :expires_at,
    principal_linked: false,
    is_anonymous: false,
    context: %{},
    claims: nil
  ]

  @type kind :: :authenticated | :anonymous

  @type t :: %__MODULE__{
          kind: kind() | nil,
          principal_id: String.t() | nil,
          principal_linked: boolean(),
          is_anonymous: boolean(),
          provider: String.t() | nil,
          user_id: String.t() | nil,
          org_id: String.t() | nil,
          email: String.t() | nil,
          context: map(),
          expires_at: integer() | nil,
          claims: map() | nil
        }
end
