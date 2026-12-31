defmodule AnonSession.WebhookEvent do
  @moduledoc """
  Verified and parsed AnonSession webhook event returned by
  `AnonSession.Webhook.verify_request/4` and `AnonSession.Webhook.handle_webhook/5`.
  """

  defstruct [
    :type,
    :delivery_id,
    :principal_id,
    :merged_from_principal_id,
    :provider,
    :user_id,
    context: %{},
    should_write_external_id: false,
    principal_ids: [],
    raw: %{}
  ]

  @type t :: %__MODULE__{
          type: String.t() | nil,
          delivery_id: String.t() | nil,
          principal_id: String.t() | nil,
          merged_from_principal_id: String.t() | nil,
          provider: String.t() | nil,
          user_id: String.t() | nil,
          context: map(),
          should_write_external_id: boolean(),
          principal_ids: [String.t()],
          raw: map()
        }
end
