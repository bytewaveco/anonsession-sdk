# AnonSession Java SDK

**Non-invasive anonymous sessions and progressive account upgrades for Java 17+ backends, CLIs, desktop apps, and AI agents.**

Keep Spring Security, Quarkus, Micronaut, WorkOS, Clerk, Auth0, Cognito, Okta, Firebase Admin, custom auth, or zero auth at all. Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and pure-Java Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (powered by Bouncy Castle).

## Install

Requires Java 17+.

### Maven

```xml
<dependency>
    <groupId>com.anonsession</groupId>
    <artifactId>anonsession</artifactId>
    <version>0.3.2</version>
</dependency>
```

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("com.anonsession:anonsession:0.3.2")
}
```

## Server quickstart

`baseUrl` defaults to `https://api.anonsession.com`.

```java
import com.anonsession.*;
import java.util.List;
import java.util.Map;

AnonSessionServer anon = AnonSessionServer.builder(
        System.getenv("ANONSESSION_PROJECT_ID"),
        System.getenv("ANONSESSION_SECRET_KEY"))
    .webhookSecret(System.getenv("ANONSESSION_WEBHOOK_SECRET"))
    .build();

// Standalone guest verification (zero network hops after JWKS cache fill)
AnonymousSession guest = anon.verifyHeaders(requestHeaders);
if (guest != null) {
    // Stable prn_... owner key for your database rows
    String principalId = guest.principalId();
}
```

### Plug into WorkOS, Clerk, Auth0, Spring Security, or custom auth

```java
// 1. Resolve one canonical principal ID across anonymous and authenticated traffic
AuthenticatedUserInput user = AuthenticatedUserInput.builder("workos", authUser.id())
    .externalId(authUser.externalId()) // skips /v1/principals/resolve when prefixed with prn_
    .email(authUser.email())
    .emailVerified(authUser.emailVerified())
    .build();

AppSession actor = anon.resolve(requestHeaders, user);

// 2. Inside your post-login callback or signup route, claim the guest session
ClaimResult claim = anon.claim(
    requestHeaders,
    AnonSessionServer.ClaimOptions.builder("workos", authUser.id())
        .email(authUser.email())
        .emailVerified(authUser.emailVerified())
        .state(oauthState) // or .claimCode(...) / .deferredToken(...) / omit for embedded flow
        .build());

if (claim.outcome() == ClaimOutcomeKind.MERGED) {
    db.migrateOwner(claim.mergedFromPrincipalId(), claim.principalId());
}
```

## Client and autonomous agents

```java
AnonSessionClient client = AnonSessionClient.builder(System.getenv("ANONSESSION_PK"))
    .build();

ActiveAnonSession session = client.ensureSession();
String jwt = session.accessToken();

// Hand off claiming to a human in a browser tab
ActiveHandoff handoff = client.startHandoff();
System.out.printf("Claim at https://yourapp.com/claim?code=%s%n", handoff.claimCode());
ClaimOutcome outcome = client.waitForHandoff(handoff);
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256 (`MessageDigest.isEqual`) and automatic `±300s` replay protection:

```java
Webhooks.WebhookHandlers handlers = Webhooks.WebhookHandlers.builder()
    .onPromoted(ev -> {
        // Brand-new account adopted ev.principalId()
    })
    .onMerged(ev -> {
        db.migrateOwner(ev.mergedFromPrincipalId(), ev.principalId());
    })
    .onExpired(ev -> {
        db.deleteExpiredDrafts(ev.principalIds());
    })
    .build();

anon.handleWebhook(requestHeaders, rawBodyBytes, AnonSessionServer.ServerWebhookOptions.DEFAULT, handlers);
```

## Development

```sh
mvn test
mvn javadoc:javadoc
mvn verify
```

## License

MIT — see [LICENSE](LICENSE).
