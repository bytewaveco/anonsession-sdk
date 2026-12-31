using System.Text;
using Xunit;

namespace AnonSession.Tests;

public sealed class WebhookTests
{
    private const string Secret = "whsec_test_secret_123";
    private const long NowSec = 1_700_000_000;

    [Fact]
    public void VerifyWebhookSignature_ValidatesHmacAndReplayWindow()
    {
        const string body = "{\"principal_ids\":[\"prn_1\"]}";
        var header = TestCrypto.SignWebhook(Secret, NowSec, body);
        var bodyBytes = Encoding.UTF8.GetBytes(body);

        Assert.True(Webhooks.VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = Secret,
            Header = header,
            RawBody = bodyBytes,
            NowSec = NowSec + 299,
        }));

        // Case-insensitive hex signature acceptance
        Assert.True(Webhooks.VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = Secret,
            Header = header.ToUpperInvariant().Replace("T=", "t=").Replace("V1=", "v1="),
            RawBody = bodyBytes,
            NowSec = NowSec,
        }));

        // Outside ±300s replay window
        Assert.False(Webhooks.VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = Secret,
            Header = header,
            RawBody = bodyBytes,
            NowSec = NowSec + 301,
        }));

        // Tampered body
        Assert.False(Webhooks.VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = Secret,
            Header = header,
            RawBody = Encoding.UTF8.GetBytes("{\"principal_ids\":[\"prn_2\"]}"),
            NowSec = NowSec,
        }));

        // Wrong secret
        Assert.False(Webhooks.VerifyWebhookSignature(new VerifyWebhookSignatureOptions
        {
            Secret = "whsec_wrong",
            Header = header,
            RawBody = bodyBytes,
            NowSec = NowSec,
        }));
    }

    [Fact]
    public async Task HandleWebhookAsync_DispatchesPromotedMergedAndExpired()
    {
        var promotedBody = """
            {"outcome":"promoted","principal_id":"prn_1","merged_from_principal_id":null,"provider":"workos","provider_user_id":"usr_1","context_json":"{\"cart\":2}","should_write_external_id":true,"idempotent_replay":false}
            """;
        var promotedHeaders = new Dictionary<string, string>
        {
            ["X-AnonSession-Signature"] = TestCrypto.SignWebhook(Secret, NowSec, promotedBody),
            ["X-AnonSession-Event"] = WebhookEventType.PrincipalPromoted,
            ["X-AnonSession-Delivery"] = "evt_1",
        };

        string? promotedPid = null;
        string? catchAllType = null;
        var promotedEvent = await Webhooks.HandleWebhookAsync(
            promotedHeaders,
            promotedBody,
            new VerifyWebhookRequestOptions { Secret = Secret, NowSec = NowSec },
            new WebhookHandlers
            {
                OnPromoted = (ev, _) =>
                {
                    promotedPid = ev.PrincipalId;
                    return Task.CompletedTask;
                },
                OnEvent = (ev, _) =>
                {
                    catchAllType = ev.Type;
                    return Task.CompletedTask;
                },
            });

        Assert.Equal(WebhookEventType.PrincipalPromoted, promotedEvent.Type);
        Assert.Equal("prn_1", promotedPid);
        Assert.Equal(WebhookEventType.PrincipalPromoted, catchAllType);
        Assert.Equal("evt_1", promotedEvent.DeliveryId);
        Assert.NotNull(promotedEvent.Promoted);
        Assert.Equal(2, promotedEvent.Promoted!.Context["cart"].GetInt32());

        var mergedBody = """
            {"outcome":"merged","principal_id":"prn_target","merged_from_principal_id":"prn_guest","provider":"clerk","provider_user_id":"usr_2","context_json":"{}","should_write_external_id":false,"idempotent_replay":false}
            """;
        var mergedHeaders = new Dictionary<string, string>
        {
            ["X-AnonSession-Signature"] = TestCrypto.SignWebhook(Secret, NowSec, mergedBody),
            ["X-AnonSession-Event"] = WebhookEventType.PrincipalMerged,
        };

        string? mergedFrom = null;
        var mergedEvent = await Webhooks.HandleWebhookAsync(
            mergedHeaders,
            mergedBody,
            new VerifyWebhookRequestOptions { Secret = Secret, NowSec = NowSec },
            new WebhookHandlers
            {
                OnMerged = (ev, _) =>
                {
                    mergedFrom = ev.MergedFromPrincipalId;
                    return Task.CompletedTask;
                },
            });
        Assert.Equal("prn_guest", mergedFrom);
        Assert.Equal("prn_target", mergedEvent.Merged!.PrincipalId);

        var expiredBody = """{"principal_ids":["prn_old_1","prn_old_2"]}""";
        var expiredHeaders = new Dictionary<string, string>
        {
            ["X-AnonSession-Signature"] = TestCrypto.SignWebhook(Secret, NowSec, expiredBody),
            ["X-AnonSession-Event"] = WebhookEventType.PrincipalExpired,
        };

        IReadOnlyList<string>? expiredIds = null;
        await Webhooks.HandleWebhookAsync(
            expiredHeaders,
            expiredBody,
            new VerifyWebhookRequestOptions { Secret = Secret, NowSec = NowSec },
            new WebhookHandlers
            {
                OnExpired = (ev, _) =>
                {
                    expiredIds = ev.PrincipalIds;
                    return Task.CompletedTask;
                },
            });

        Assert.NotNull(expiredIds);
        Assert.Equal(2, expiredIds!.Count);
        Assert.Equal("prn_old_1", expiredIds[0]);
    }

    [Fact]
    public void VerifyWebhookRequest_RejectsBadSignatureAndUnknownEvent()
    {
        var headers = new Dictionary<string, string>
        {
            ["X-AnonSession-Signature"] = "t=100,v1=deadbeef",
            ["X-AnonSession-Event"] = WebhookEventType.PrincipalExpired,
        };

        var sigErr = Assert.Throws<AnonSessionException>(() =>
            Webhooks.VerifyWebhookRequest(headers, "{}", new VerifyWebhookRequestOptions { Secret = Secret, NowSec = NowSec }));
        Assert.Equal(401, sigErr.Status);
        Assert.Equal("invalid_webhook_signature", sigErr.Code);

        const string body = "{}";
        var unknownHeaders = new Dictionary<string, string>
        {
            ["X-AnonSession-Signature"] = TestCrypto.SignWebhook(Secret, NowSec, body),
            ["X-AnonSession-Event"] = "principal.unknown",
        };
        var unknownErr = Assert.Throws<AnonSessionException>(() =>
            Webhooks.VerifyWebhookRequest(unknownHeaders, body, new VerifyWebhookRequestOptions { Secret = Secret, NowSec = NowSec }));
        Assert.Equal(400, unknownErr.Status);
        Assert.Equal("unknown_webhook_event", unknownErr.Code);
    }
}
