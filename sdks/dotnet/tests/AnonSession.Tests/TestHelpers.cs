using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace AnonSession.Tests;

internal sealed class FakeTimeProvider : TimeProvider
{
    private DateTimeOffset _utcNow;

    public FakeTimeProvider(DateTimeOffset initialUtcNow)
    {
        _utcNow = initialUtcNow;
    }

    public override DateTimeOffset GetUtcNow() => _utcNow;

    public void Advance(TimeSpan delta)
    {
        _utcNow = _utcNow.Add(delta);
    }
}

internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> _handler;

    public bool Disposed { get; private set; }

    public StubHttpMessageHandler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler)
    {
        _handler = handler;
    }

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        return _handler(request, cancellationToken);
    }

    protected override void Dispose(bool disposing)
    {
        Disposed = true;
        base.Dispose(disposing);
    }
}

internal static class TestCrypto
{
    public static HttpResponseMessage JsonResponse(
        object payload,
        HttpStatusCode status = HttpStatusCode.OK,
        Dictionary<string, string>? headers = null)
    {
        var json = JsonSerializer.Serialize(payload);
        var res = new HttpResponseMessage(status)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json"),
        };
        if (headers is not null)
        {
            foreach (var kv in headers)
            {
                res.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
        }

        return res;
    }

    public static (JwkKey Jwk, Func<Dictionary<string, object?>, string> Sign) CreateEs256Signer(string kid)
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = ecdsa.ExportParameters(includePrivateParameters: false);
        var jwk = new JwkKey
        {
            Kty = "EC",
            Kid = kid,
            Alg = SigningAlgorithm.ES256,
            Use = "sig",
            Crv = "P-256",
            X = JwksVerifier.Base64UrlEncode(pub.Q.X!),
            Y = JwksVerifier.Base64UrlEncode(pub.Q.Y!),
        };

        string Sign(Dictionary<string, object?> claims)
        {
            var header = EncodeSegment(new Dictionary<string, object?> { ["alg"] = SigningAlgorithm.ES256, ["kid"] = kid, ["typ"] = "JWT" });
            var payload = EncodeSegment(claims);
            var signingInput = Encoding.ASCII.GetBytes($"{header}.{payload}");
            var sig = ecdsa.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            return $"{header}.{payload}.{JwksVerifier.Base64UrlEncode(sig)}";
        }

        return (jwk, Sign);
    }

    public static (JwkKey Jwk, Func<Dictionary<string, object?>, string> Sign) CreateRs256Signer(string kid)
    {
        var rsa = RSA.Create(2048);
        var pub = rsa.ExportParameters(includePrivateParameters: false);
        var jwk = new JwkKey
        {
            Kty = "RSA",
            Kid = kid,
            Alg = SigningAlgorithm.RS256,
            Use = "sig",
            N = JwksVerifier.Base64UrlEncode(pub.Modulus!),
            E = JwksVerifier.Base64UrlEncode(pub.Exponent!),
        };

        string Sign(Dictionary<string, object?> claims)
        {
            var header = EncodeSegment(new Dictionary<string, object?> { ["alg"] = SigningAlgorithm.RS256, ["kid"] = kid, ["typ"] = "JWT" });
            var payload = EncodeSegment(claims);
            var signingInput = Encoding.ASCII.GetBytes($"{header}.{payload}");
            var sig = rsa.SignData(signingInput, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return $"{header}.{payload}.{JwksVerifier.Base64UrlEncode(sig)}";
        }

        return (jwk, Sign);
    }

    public static (JwkKey Jwk, Func<Dictionary<string, object?>, string> Sign) CreateMLDsaSigner(string alg, string kid)
    {
        var parameters = alg == SigningAlgorithm.MLDsa44
            ? MLDsaParameters.ml_dsa_44
            : MLDsaParameters.ml_dsa_65;

        var keyGen = new MLDsaKeyPairGenerator();
        keyGen.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
        var pair = keyGen.GenerateKeyPair();
        var pubKey = (MLDsaPublicKeyParameters)pair.Public;
        var privKey = (MLDsaPrivateKeyParameters)pair.Private;

        var jwk = new JwkKey
        {
            Kty = "AKP",
            Kid = kid,
            Alg = alg,
            Use = "sig",
            Pub = JwksVerifier.Base64UrlEncode(pubKey.GetEncoded()),
        };

        string Sign(Dictionary<string, object?> claims)
        {
            var header = EncodeSegment(new Dictionary<string, object?> { ["alg"] = alg, ["kid"] = kid, ["typ"] = "JWT" });
            var payload = EncodeSegment(claims);
            var signingInput = Encoding.ASCII.GetBytes($"{header}.{payload}");
            var signer = new MLDsaSigner(parameters, deterministic: false);
            signer.Init(true, privKey);
            signer.BlockUpdate(signingInput, 0, signingInput.Length);
            var sig = signer.GenerateSignature();
            return $"{header}.{payload}.{JwksVerifier.Base64UrlEncode(sig)}";
        }

        return (jwk, Sign);
    }

    public static string EncodeSegment(object value)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(value);
        return JwksVerifier.Base64UrlEncode(json);
    }

    public static string SignWebhook(string secret, long timestamp, string rawBody)
    {
        var payload = Encoding.UTF8.GetBytes($"{timestamp}.{rawBody}");
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), payload);
        var hex = Convert.ToHexString(mac).ToLowerInvariant();
        return $"t={timestamp},v1={hex}";
    }

    public static Dictionary<string, object?> DefaultAnonClaims(
        long nowSec,
        string projectId = "prj_test",
        string baseUrl = "https://api.anonsession.test",
        string principalId = "prn_0195a6f0-1234-7000-8000-000000000001")
    {
        return new Dictionary<string, object?>
        {
            ["iss"] = $"{baseUrl}/v1/projects/{projectId}",
            ["sub"] = principalId,
            ["aud"] = projectId,
            ["iat"] = nowSec - 10,
            ["exp"] = nowSec + 600,
            ["jti"] = "tok_test_1",
            ["anon"] = true,
            ["sid"] = "rfs_test_1",
            ["ctx"] = new Dictionary<string, object?> { ["tier"] = "guest" },
        };
    }
}
