# AnonSession Kotlin SDK

**Non-invasive anonymous sessions and progressive account upgrades for Kotlin/JVM backends (Ktor, Spring Boot, Micronaut), desktop apps, CLIs, and AI agents.**

Verifies anonymous JWTs locally with zero network hops across `ES256`, `RS256`, and pure-JVM Post-Quantum FIPS 204 `ML-DSA-44` / `ML-DSA-65` (RFC 9964) via BouncyCastle — built on Kotlin Coroutines, `kotlinx.serialization`, and JDK 17 `java.net.http.HttpClient`.

## Installation

Requires JVM 17+ and Kotlin 2.1+.

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("com.anonsession:anonsession-kotlin:0.3.2")
}
```

### Maven

```xml
<dependency>
    <groupId>com.anonsession</groupId>
    <artifactId>anonsession-kotlin</artifactId>
    <version>0.3.2</version>
</dependency>
```

## Server Quickstart

`baseUrl` defaults to `https://api.anonsession.com`.

```kotlin
import com.anonsession.*

val anon = AnonSessionServer(
    ServerOptions(
        projectId = System.getenv("ANONSESSION_PROJECT_ID"),
        secretKey = System.getenv("ANONSESSION_SECRET_KEY"),
        webhookSecret = System.getenv("ANONSESSION_WEBHOOK_SECRET"),
        onMerge = { event ->
            db.migrateOwner(from = event.fromPrincipalId, to = event.toPrincipalId)
        },
    ),
)

// Standalone guest verification (zero network hops after JWKS cache warm-up)
val guest: AnonymousSession? = anon.verifyHeaders(requestHeaders)
if (guest != null) {
    // Stable prn_... owner key for your database rows
    val ownerId = guest.principalId
}
```

### Pair With Your Existing Auth Library

```kotlin
// 1. Resolve one canonical principal ID across anonymous and authenticated traffic
val session: AppSession? = anon.resolve(
    headers = requestHeaders,
    authenticatedUser = currentUser?.let {
        AuthenticatedUserInput(
            provider = "workos",
            userId = it.id,
            externalId = it.externalId, // skips /v1/principals/resolve when prefixed with prn_
            email = it.email,
            emailVerified = it.emailVerified,
        )
    },
)

// 2. Inside your post-login callback or claim route, atomically claim the guest session
val claim: ClaimResult = anon.claim(
    headers = requestHeaders,
    options = ClaimOptions(
        provider = "workos",
        userId = user.id,
        email = user.email,
        emailVerified = user.emailVerified,
        state = oauthState, // or claimCode / deferredToken / omit for embedded flow
    ),
)
```

## Client & Autonomous Agents

```kotlin
val client = AnonSessionClient(
    ClientOptions(
        publishableKey = System.getenv("ANONSESSION_PK"),
    ),
)

val session: ActiveAnonSession = client.ensureSession()

// Hand off claiming to a human in a browser tab (PKCE SHA-256)
val handoff: ActiveHandoff = client.startHandoff()
println("Claim at https://yourapp.com/claim?code=${handoff.claimCode}")
val outcome: ClaimOutcome? = client.waitForHandoff(handoff)
```

## Webhooks

Verify signed `X-AnonSession-Signature` webhooks with constant-time HMAC-SHA256 (`MessageDigest.isEqual`) and a `±300s` replay window:

```kotlin
anon.handleWebhook(
    headers = requestHeaders,
    rawBody = rawBodyBytes,
    handlers = WebhookHandlers(
        onPromoted = { ev -> println("Promoted ${ev.principalId} -> ${ev.userId}") },
        onMerged = { ev -> db.migrateOwner(ev.mergedFromPrincipalId, ev.principalId) },
        onExpired = { ev -> db.deleteExpiredDrafts(ev.principalIds) },
    ),
)
```

## Development

```sh
gradle check
gradle dokkaGeneratePublicationHtml
gradle publishToMavenLocal
```

## License

MIT — see [LICENSE](LICENSE).
