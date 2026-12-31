using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace AnonSession;

/// <summary>
/// Stateless SHA-256 Proof-of-Work utilities used for public anonymous session mint challenges.
/// </summary>
public static class ProofOfWork
{
    /// <summary>
    /// Default safety cap on Proof-of-Work hash iterations (<c>10_000_000</c>).
    /// </summary>
    public const int DefaultMaxIterations = 10_000_000;

    /// <summary>
    /// Counts consecutive leading zero bits from the most-significant bit of <paramref name="digest"/>.
    /// </summary>
    /// <param name="digest">Raw digest bytes (typically a 32-byte SHA-256 output).</param>
    /// <returns>Number of consecutive leading zero bits.</returns>
    public static int CountLeadingZeroBits(ReadOnlySpan<byte> digest)
    {
        var bits = 0;

        for (var i = 0; i < digest.Length; i++)
        {
            var b = digest[i];
            if (b == 0)
            {
                bits += 8;
            }
            else
            {
                return bits + AnonSessionPolicy.LeadingZeroBitsByte(b);
            }
        }

        return bits;
    }

    /// <summary>
    /// Solves an AnonSession stateless SHA-256 Proof-of-Work challenge.
    /// Finds a decimal nonce string such that <c>SHA-256("{challenge}:{nonce}")</c> has at least <paramref name="difficulty"/> leading zero bits.
    /// </summary>
    /// <param name="challenge">Stateless challenge string returned by <c>POST /v1/challenges/pow</c>.</param>
    /// <param name="difficulty">Required leading zero bits (<c>1..32</c>).</param>
    /// <param name="maxIterations">Safety cap on hash iterations before throwing (default: <c>10_000_000</c>).</param>
    /// <param name="startNonce">Initial non-negative decimal nonce to start searching from (default: <c>0</c>).</param>
    /// <param name="cancellationToken">Optional cancellation token checked periodically during solving.</param>
    /// <returns>Decimal nonce string satisfying the challenge difficulty.</returns>
    /// <exception cref="AnonSessionException">
    /// Thrown with status <c>400</c> (<c>"invalid_pow_difficulty"</c>) when <paramref name="difficulty"/> is outside <c>1..32</c>,
    /// or status <c>500</c> (<c>"pow_exhausted"</c>) when no solution is found within <paramref name="maxIterations"/>.
    /// </exception>
    /// <exception cref="OperationCanceledException">Thrown when <paramref name="cancellationToken"/> is canceled.</exception>
    public static string SolveChallenge(
        string challenge,
        int difficulty,
        int maxIterations = DefaultMaxIterations,
        long startNonce = 0,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(challenge);

        if (difficulty < 1 || difficulty > 32)
        {
            throw new AnonSessionException(
                400,
                "invalid_pow_difficulty",
                $"Invalid PoW difficulty: {difficulty}");
        }

        if (maxIterations <= 0)
        {
            throw new AnonSessionException(
                400,
                "invalid_pow_options",
                $"Invalid maxIterations: {maxIterations}");
        }

        if (startNonce < 0)
        {
            throw new AnonSessionException(
                400,
                "invalid_pow_options",
                $"Invalid startNonce: {startNonce}");
        }

        var prefixBytes = Encoding.UTF8.GetBytes($"{challenge}:");
        var buffer = new byte[prefixBytes.Length + 24];
        Buffer.BlockCopy(prefixBytes, 0, buffer, 0, prefixBytes.Length);
        Span<byte> hash = stackalloc byte[32];

        for (var i = 0; i < maxIterations; i++)
        {
            if ((i & 0xfff) == 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            var nonce = startNonce + i;
            if (!Utf8Formatter.TryFormat(nonce, buffer.AsSpan(prefixBytes.Length), out var written))
            {
                throw new AnonSessionException(500, "pow_format_error", "Failed to format PoW nonce");
            }

            SHA256.HashData(buffer.AsSpan(0, prefixBytes.Length + written), hash);
            if (CountLeadingZeroBits(hash) >= difficulty)
            {
                return Encoding.ASCII.GetString(buffer, prefixBytes.Length, written);
            }
        }

        throw new AnonSessionException(
            500,
            "pow_exhausted",
            $"Failed to solve Proof-of-Work within {maxIterations} iterations");
    }
}
