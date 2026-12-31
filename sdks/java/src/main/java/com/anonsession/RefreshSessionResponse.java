package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/sessions/refresh}.
 *
 * @param principalId canonical principal identifier ({@code prn_...}).
 * @param accessToken newly minted short-lived Bearer JWT.
 * @param refreshToken newly rotated opaque refresh token ({@code asr_...}), present in bearer mode and {@code null} in cookie mode.
 * @param tokenType token scheme (always {@code "Bearer"}).
 * @param expiresIn access token lifetime in seconds.
 * @param expiresAt access token expiry Unix timestamp in seconds.
 * @param alg algorithm used to sign {@code accessToken}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RefreshSessionResponse(
        @JsonProperty("principal_id") String principalId,
        @JsonProperty("access_token") String accessToken,
        @JsonProperty("refresh_token") String refreshToken,
        @JsonProperty("token_type") String tokenType,
        @JsonProperty("expires_in") long expiresIn,
        @JsonProperty("expires_at") long expiresAt,
        @JsonProperty("alg") SigningAlg alg) {
}
