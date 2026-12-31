using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace AnonSession.Tests;

public sealed class PowTests
{
    [Fact]
    public void CountLeadingZeroBits_CountsExactPrefixBits()
    {
        Assert.Equal(0, ProofOfWork.CountLeadingZeroBits([0x80, 0x00]));
        Assert.Equal(1, ProofOfWork.CountLeadingZeroBits([0x40, 0xff]));
        Assert.Equal(8, ProofOfWork.CountLeadingZeroBits([0x00, 0x80]));
        Assert.Equal(12, ProofOfWork.CountLeadingZeroBits([0x00, 0x08]));
        Assert.Equal(32, ProofOfWork.CountLeadingZeroBits([0x00, 0x00, 0x00, 0x00]));
    }

    [Fact]
    public void SolveChallenge_FindsValidNonceWithStartNonce()
    {
        const string challenge = "pow_test_challenge_v1";
        var nonce = ProofOfWork.SolveChallenge(challenge, difficulty: 10, startNonce: 100);

        Assert.True(long.Parse(nonce) >= 100);
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes($"{challenge}:{nonce}"));
        Assert.True(ProofOfWork.CountLeadingZeroBits(digest) >= 10);
    }

    [Fact]
    public void SolveChallenge_ValidatesInputsAndCancellation()
    {
        var invalidLow = Assert.Throws<AnonSessionException>(() => ProofOfWork.SolveChallenge("c", 0));
        Assert.Equal("invalid_pow_difficulty", invalidLow.Code);

        var invalidHigh = Assert.Throws<AnonSessionException>(() => ProofOfWork.SolveChallenge("c", 33));
        Assert.Equal("invalid_pow_difficulty", invalidHigh.Code);

        var exhausted = Assert.Throws<AnonSessionException>(() =>
            ProofOfWork.SolveChallenge("unlikely_to_match_32_bits", 32, maxIterations: 5));
        Assert.Equal("pow_exhausted", exhausted.Code);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            ProofOfWork.SolveChallenge("c", 16, cancellationToken: cts.Token));
    }
}
