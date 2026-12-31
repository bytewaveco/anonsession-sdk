package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/claims/redirect}.
 *
 * @param ticketId claim ticket identifier ({@code clm_...}).
 * @param state opaque OAuth {@code state} parameter bound to the caller's anonymous refresh session.
 * @param expiresAt ticket expiry Unix timestamp in seconds.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record RedirectClaimStarted(
        @JsonProperty("ticket_id") String ticketId,
        @JsonProperty("state") String state,
        @JsonProperty("expires_at") long expiresAt) {
}
