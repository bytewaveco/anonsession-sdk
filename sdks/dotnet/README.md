# AnonSession .NET SDK

**Non-invasive anonymous sessions and progressive account upgrades for .NET 8+ backends, CLIs, desktop apps, and AI agents.**
Keep ASP.NET Core Identity, WorkOS, Clerk, Auth0, Entra ID, Cognito, or zero auth at all.
Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65`.

## Install

Requires .NET 8.0 or later.

```sh
dotnet add package AnonSession
```

## Server quickstart (ASP.NET Core / Minimal APIs)

`BaseUrl` defaults to `https://api.anonsession.com`.

```csharp
using AnonSession;

using var anon = new AnonSessionServer(new AnonSessionServerOptions
{
    ProjectId = Environment.GetEnvironmentVariable("ANONSESSION_PROJECT_ID")!,
    SecretKey = Environment.GetEnvironmentVariable("ANONSESSION_SECRET_KEY")!,
    WebhookSecret = Environment.GetEnvironmentVariable("ANONSESSION_WEBHOOK_SECRET"),
});

// Standalone guest verification (zero network hops after JWKS cache fill)
var headers = new Dictionary<string, string>
{
    ["Authorization"] = "Bearer <anon-jwt>",
};

var guest = await anon.VerifyHeadersAsync(headers);
if (guest is not null)
{
    // Stable prn_... owner key for your database rows
    Console.WriteLine(guest.PrincipalId);
}
```

### Plug into WorkOS, Clerk, Auth0, ASP.NET Identity, or custom auth

```csharp
// 1. Resolve one canonical principal ID across anonymous and authenticated traffic
var actor = await anon.ResolveHeadersAsync(headers, new AuthenticatedUserInput
{
    Provider = "workos",
    UserId = user.Id,
    ExternalId = user.ExternalId, // skips /v1/principals/resolve when prefixed with prn_
    Email = user.Email,
    EmailVerified = user.EmailVerified,
});

// 2. Inside your post-login callback or signup route, claim the guest session
var claim = await anon.ClaimAsync(
    new ClaimOptions
    {
        Provider = "workos",
        UserId = user.Id,
        Email = user.Email,
        EmailVerified = user.EmailVerified,
        State = oauthState, // or ClaimCode / DeferredToken / omit for embedded flow
    },
    headers);

if (claim.Outcome == ClaimOutcomeKind.Merged && claim.MergedFromPrincipalId is not null)
{
    await db.MigrateOwnerAsync(claim.MergedFromPrincipalId, claim.PrincipalId);
}
```

## Client and autonomous agents

```csharp
using var client = new AnonSessionClient(new AnonSessionClientOptions
{
    PublishableKey = Environment.GetEnvironmentVariable("ANONSESSION_PK")!,
});

var session = await client.EnsureSessionAsync();
Console.WriteLine($"Guest principal: {session.PrincipalId}");

// Hand off claiming to a human in a browser tab
var handoff = await client.StartHandoffAsync();
Console.WriteLine($"Claim at https://yourapp.com/claim?code={handoff.ClaimCode}");

var outcome = await client.WaitForHandoffAsync(handoff);
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256 (`±300s` replay window):

```csharp
await anon.HandleWebhookAsync(
    headers,
    rawBodyBytes,
    new WebhookHandlers
    {
        OnPromoted = async (ev, ct) =>
        {
            // Brand-new account adopted guest principalId
            await Task.CompletedTask;
        },
        OnMerged = async (ev, ct) =>
        {
            await db.MigrateOwnerAsync(ev.MergedFromPrincipalId, ev.PrincipalId, ct);
        },
        OnExpired = async (ev, ct) =>
        {
            await db.DeleteExpiredDraftsAsync(ev.PrincipalIds, ct);
        },
    });
```

## Development

```sh
dotnet build
dotnet test
dotnet pack src/AnonSession/AnonSession.csproj -c Release
```

## License

MIT — see [LICENSE](LICENSE).
