defmodule AnonSession.Pow do
  @moduledoc """
  Stateless SHA-256 Proof-of-Work challenge solver used during public session minting
  when a project enforces Proof-of-Work or adaptive abuse challenges.
  """

  alias AnonSession.Error
  alias AnonSession.Policy

  @default_max_iterations 10_000_000

  @doc """
  Returns the default maximum number of Proof-of-Work hash iterations (`10_000_000`).
  """
  @spec default_max_iterations() :: pos_integer()
  def default_max_iterations, do: @default_max_iterations

  @doc """
  Counts the number of consecutive leading zero bits from the most-significant bit
  of an arbitrary-length binary digest.
  """
  @spec count_leading_zero_bits(binary()) :: non_neg_integer()
  def count_leading_zero_bits(digest) when is_binary(digest) do
    do_count_leading_zero_bits(digest, 0)
  end

  defp do_count_leading_zero_bits(<<0, rest::binary>>, acc) do
    do_count_leading_zero_bits(rest, acc + 8)
  end

  defp do_count_leading_zero_bits(<<byte, _rest::binary>>, acc) do
    acc + Policy.leading_zero_bits_byte(byte)
  end

  defp do_count_leading_zero_bits(<<>>, acc), do: acc

  @doc """
  Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.

  Finds a decimal nonce string such that `:crypto.hash(:sha256, "\#{challenge}:\#{nonce}")`
  has at least `difficulty` leading zero bits (`1..32`).

  ## Options

  - `:max_iterations` — safety cap on hash attempts (default: `10_000_000`).
  - `:start_nonce` — starting integer nonce (default: `0`).
  """
  @spec solve_challenge(String.t(), integer(), keyword()) ::
          {:ok, String.t()} | {:error, Error.t()}
  def solve_challenge(challenge, difficulty, opts \\ [])

  def solve_challenge(_challenge, difficulty, _opts)
      when not is_integer(difficulty) or difficulty < 1 or difficulty > 32 do
    {:error, Error.new(400, "invalid_pow_difficulty", "Invalid PoW difficulty: #{difficulty}")}
  end

  def solve_challenge(challenge, difficulty, opts) when is_binary(challenge) do
    max_iterations = Keyword.get(opts, :max_iterations, @default_max_iterations)
    start_nonce = Keyword.get(opts, :start_nonce, 0)

    if not is_integer(max_iterations) or max_iterations <= 0 do
      {:error, Error.new(400, "invalid_pow_options", "max_iterations must be positive")}
    else
      prefix = challenge <> ":"
      limit = start_nonce + max_iterations
      search_nonce(prefix, difficulty, start_nonce, limit, max_iterations)
    end
  end

  defp search_nonce(_prefix, _difficulty, nonce, limit, max_iterations) when nonce >= limit do
    {:error,
     Error.new(
       500,
       "pow_exhausted",
       "Failed to solve Proof-of-Work within #{max_iterations} iterations"
     )}
  end

  defp search_nonce(prefix, difficulty, nonce, limit, max_iterations) do
    nonce_str = Integer.to_string(nonce)
    digest = :crypto.hash(:sha256, [prefix, nonce_str])

    if count_leading_zero_bits(digest) >= difficulty do
      {:ok, nonce_str}
    else
      search_nonce(prefix, difficulty, nonce + 1, limit, max_iterations)
    end
  end
end
