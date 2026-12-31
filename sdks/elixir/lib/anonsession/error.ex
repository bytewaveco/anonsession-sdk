defmodule AnonSession.Error do
  @moduledoc """
  Structured exception returned by AnonSession HTTP clients, JWKS verification,
  Proof-of-Work solving, and webhook verification.
  """

  defexception [:status, :code, :message, :request_id, :retry_after]

  @type t :: %__MODULE__{
          status: integer(),
          code: String.t(),
          message: String.t(),
          request_id: String.t() | nil,
          retry_after: integer() | nil
        }

  @doc """
  Creates a new `AnonSession.Error` struct.
  """
  @spec new(integer(), String.t(), String.t(), keyword()) :: t()
  def new(status, code, message, opts \\ []) do
    %__MODULE__{
      status: status,
      code: code,
      message: message,
      request_id: Keyword.get(opts, :request_id),
      retry_after: Keyword.get(opts, :retry_after)
    }
  end

  @impl true
  @spec message(t()) :: String.t()
  def message(%__MODULE__{status: status, code: code, message: msg}) do
    "AnonSession.Error (#{status} #{code}): #{msg}"
  end
end
