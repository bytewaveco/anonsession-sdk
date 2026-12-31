# frozen_string_literal: true

require "digest"
require_relative "test_helper"

class PowTest < Minitest::Test
  def test_count_leading_zero_bits
    assert_equal 0, AnonSession::Pow.count_leading_zero_bits("\x80\x00".b)
    assert_equal 1, AnonSession::Pow.count_leading_zero_bits("\x40\x00".b)
    assert_equal 8, AnonSession::Pow.count_leading_zero_bits("\x00\x80".b)
    assert_equal 12, AnonSession::Pow.count_leading_zero_bits("\x00\x0f\xff".b)
    assert_equal 24, AnonSession::Pow.count_leading_zero_bits("\x00\x00\x00\xff".b)
    assert_equal 32, AnonSession::Pow.count_leading_zero_bits([0, 0, 0, 0])
  end

  def test_solve_pow_challenge_finds_valid_nonce
    challenge = "ruby-pow-test-challenge"
    difficulty = 10
    nonce = AnonSession::Pow.solve_pow_challenge(challenge, difficulty)

    assert_match(/\A\d+\z/, nonce)
    digest = Digest::SHA256.digest("#{challenge}:#{nonce}")
    assert_operator AnonSession::Pow.count_leading_zero_bits(digest), :>=, difficulty
  end

  def test_solve_pow_challenge_respects_start_nonce
    challenge = "ruby-pow-start-nonce"
    nonce = AnonSession::Pow.solve_pow_challenge(challenge, 8, start_nonce: 5000)

    assert_operator nonce.to_i, :>=, 5000
    digest = Digest::SHA256.digest("#{challenge}:#{nonce}")
    assert_operator AnonSession::Pow.count_leading_zero_bits(digest), :>=, 8
  end

  def test_solve_pow_challenge_rejects_invalid_difficulty
    err = assert_raises(AnonSession::Error) do
      AnonSession::Pow.solve_pow_challenge("chal", 0)
    end
    assert_equal 400, err.status
    assert_equal "invalid_pow_difficulty", err.code

    err_high = assert_raises(AnonSession::Error) do
      AnonSession::Pow.solve_pow_challenge("chal", 33)
    end
    assert_equal "invalid_pow_difficulty", err_high.code
  end

  def test_solve_pow_challenge_raises_when_exhausted
    err = assert_raises(AnonSession::Error) do
      AnonSession::Pow.solve_pow_challenge("chal", 32, max_iterations: 5)
    end
    assert_equal 500, err.status
    assert_equal "pow_exhausted", err.code
  end
end
