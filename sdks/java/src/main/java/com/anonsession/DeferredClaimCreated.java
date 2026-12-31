package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/claims/deferred}.
 *
 * @param ticketId claim ticket identifier ({@code clm_...}).
 * @param deferredToken one-time deferred claim token ({@code dct_...}) suitable for receipt emails or SMS links.
 * @param expiresAt token expiry Unix timestamp in seconds.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record DeferredClaimCreated(
        @JsonProperty("ticket_id") String ticketId,
        @JsonProperty("deferred_token") String deferredToken,
        @JsonProperty("expires_at") long expiresAt) {
}
