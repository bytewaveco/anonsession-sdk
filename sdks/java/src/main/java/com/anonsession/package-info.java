/**
 * Official AnonSession Java SDK.
 *
 * <p>Provides non-invasive anonymous sessions and progressive account upgrades for Java 17+
 * backends, CLIs, desktop apps, and autonomous agents:
 *
 * <ul>
 *   <li>{@link com.anonsession.AnonSessionServer} — provider-agnostic server SDK for zero-hop local
 *       JWKS verification ({@code ES256}, {@code RS256}, {@code ML-DSA-44}, {@code ML-DSA-65}),
 *       unified session resolution, all four atomic claim flows, and webhook handling.
 *   <li>{@link com.anonsession.AnonSessionClient} — thread-safe client SDK with single-flight
 *       session coalescing, automatic SHA-256 Proof-of-Work solving, and PKCE cross-context handoffs.
 *   <li>{@link com.anonsession.JwksVerifier} — standalone JWKS verifier with bounded stale serving,
 *       failure backoff, and concurrent key-rotation coalescing.
 *   <li>{@link com.anonsession.Webhooks} — constant-time HMAC-SHA256 webhook signature verification
 *       and typed event dispatch.
 *   <li>{@link com.anonsession.ProofOfWork} — stateless SHA-256 leading-zero-bit Proof-of-Work
 *       solver.
 *   <li>{@link com.anonsession.AnonSessionPolicy} — pure protocol policy predicates shared across
 *       all official AnonSession SDKs.
 * </ul>
 */
package com.anonsession;
