// Package anonsession provides the official Go SDK for AnonSession — provider-agnostic
// anonymous sessions and progressive account upgrades for WorkOS, Clerk, Auth0, OIDC,
// Twitch, and custom auth stacks.
//
// Key capabilities:
//   - Zero-hop local JWT verification via [JwksVerifier] supporting ES256, RS256,
//     and pure-Go Post-Quantum FIPS 204 ML-DSA-44 / ML-DSA-65 (RFC 9964).
//   - Non-invasive, provider-agnostic server helper via [NewServer] / [AnonSessionServer]
//     compatible with net/http, Gin, Echo, Chi, Fiber adapters, and any auth library.
//   - Resilient client via [NewClient] / [AnonSessionClient] with single-flight refresh
//     coalescing, transient-error identity preservation, automatic SHA-256 Proof-of-Work
//     solving, and PKCE human claim handoffs.
//   - Constant-time HMAC-SHA256 webhook verification and typed event dispatch via
//     [VerifyWebhookSignature], [VerifyWebhookRequest], and [HandleWebhook].
package anonsession

// Version is the semantic version of the AnonSession Go SDK.
const Version = "0.3.2"
