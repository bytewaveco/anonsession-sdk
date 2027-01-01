package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/sessions}.
 *
 * @param principalId canonical principal identifier ({@code prn_...}).
 * @param accessToken short-lived signed Bearer JWT ({@code ES256}, {@code RS256}, {@code ML-DSA-44}, or {@code ML-DSA-65}).
 * @param refreshToken rotating 32-byte opaque refresh token ({@code asr_...}), present in bearer mode and {@code null} in cookie mode.
 * @param tokenType token scheme (always {@code "Bearer"}).
 * @param expiresIn access token lifetime in seconds.
 * @param expiresAt access token expiry Unix timestamp in seconds.
 * @param alg algorithm used to sign {@code accessToken}.
 * @param deduped {@code true} when an existing active principal was returned via {@code dedupe_key}.
 * @param sessionType recorded session type ({@link SessionType#HUMAN} or {@link SessionType#AGENT}), or {@code null} when unknown.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record MintSessionResponse(
        @JsonProperty("principal_id") String principalId,
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("refresh_token") String refreshToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn,
        @JsonProperty("expires_at") long expiresAt,
        @JsonProperty("alg") SigningAlg alg,
        @JsonProperty("deduped") boolean deduped,
        @JsonProperty("session_type") SessionType sessionType) {

    /**
     * Backward-compatible constructor defaulting {@code sessionType} to {@code null}.
     *
     * @param principalId canonical principal identifier ({@code prn_...}).
     * @param accessToken short-lived signed Bearer JWT.
     * @param refreshToken rotating opaque refresh token, or {@code null} in cookie mode.
     * @param tokenType token scheme (always {@code "Bearer"}).
     * @param expiresIn access token lifetime in seconds.
     * @param expiresAt access token expiry Unix timestamp in seconds.
     * @param alg algorithm used to sign {@code accessToken}.
     * @param deduped {@code true} when an existing active principal was returned via {@code dedupe_key}.
     */
    public MintSessionResponse(
            String principalId,
            String accessToken,
            String refreshToken,
            String tokenType,
            long expiresIn,
            long expiresAt,
            SigningAlg alg,
            boolean deduped) {
        this(principalId, accessToken, refreshToken, tokenType, expiresIn, expiresAt, alg, deduped, null);
    }
}
