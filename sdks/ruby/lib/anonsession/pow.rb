# frozen_string_literal: true

require "digest"
require_relative "error"
require_relative "policy"

module AnonSession
  # Stateless SHA-256 Proof-of-Work solver matching AnonSession's `sha256-leading-zero-bits` algorithm.
  #
  # @example Solving a Proof-of-Work challenge
  #   nonce = AnonSession::Pow.solve_pow_challenge("chal_abc", 12)
  module Pow
    # Default safety cap on Proof-of-Work hash iterations before raising an error.
    #
    # @return [Integer]
    DEFAULT_MAX_ITERATIONS = 10_000_000

    module_function

    # Counts consecutive leading zero bits from the most-significant bit of a digest.
    #
    # @param digest [String, Array<Integer>] Raw digest bytes (typically a 32-byte binary SHA-256 output).
    # @return [Integer] Number of consecutive leading zero bits.
    # @example
    #   AnonSession::Pow.count_leading_zero_bits("\x00\x0f".b) #=> 12
    def count_leading_zero_bits(digest)
      bytes = digest.is_a?(String) ? digest.bytes : digest
      bits = 0
      bytes.each do |byte|
        return bits + Policy.leading_zero_bits_byte(byte) unless byte.zero?

        bits += 8
      end
      bits
    end

    # Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
    #
    # Searches for a decimal nonce string such that `SHA-256("#{challenge}:#{nonce}")` has at least
    # `difficulty` leading zero bits (`1..32`).
    #
    # @param challenge [String] Stateless challenge string returned by `POST /v1/challenges/pow`.
    # @param difficulty [Integer] Required number of leading zero bits (`1..32`).
    # @param max_iterations [Integer] Safety cap on hash iterations before raising (default: `10_000_000`).
    # @param start_nonce [Integer] Starting non-negative integer nonce (default: `0`).
    # @return [String] Decimal nonce string satisfying the required difficulty.
    # @raise [AnonSession::Error] With `400 invalid_pow_difficulty` when `difficulty` is outside `1..32`,
    #   or `500 pow_exhausted` when no solution is found within `max_iterations`.
    # @example
    #   nonce = AnonSession::Pow.solve_pow_challenge("challenge-1", 8)
    def solve_pow_challenge(challenge, difficulty, max_iterations: DEFAULT_MAX_ITERATIONS, start_nonce: 0)
      unless difficulty.is_a?(Integer) && difficulty >= 1 && difficulty <= 32
        raise Error.new(
          status: 400,
          code: "invalid_pow_difficulty",
          message: "Invalid PoW difficulty: #{difficulty.inspect}"
        )
      end

      unless start_nonce.is_a?(Integer) && start_nonce >= 0
        raise Error.new(
          status: 400,
          code: "invalid_pow_start_nonce",
          message: "Invalid PoW start_nonce: #{start_nonce.inspect}"
        )
      end

      limit = max_iterations.to_i
      limit = DEFAULT_MAX_ITERATIONS if limit <= 0

      prefix = "#{challenge}:"
      sha = Digest::SHA256.new
      end_nonce = start_nonce + limit
      nonce = start_nonce

      while nonce < end_nonce
        nonce_str = nonce.to_s
        sha.reset
        sha.update(prefix)
        sha.update(nonce_str)
        digest = sha.digest
        return nonce_str if count_leading_zero_bits(digest) >= difficulty

        nonce += 1
      end

      raise Error.new(
        status: 500,
        code: "pow_exhausted",
        message: "Failed to solve Proof-of-Work within #{limit} iterations"
      )
    end
  end
end
