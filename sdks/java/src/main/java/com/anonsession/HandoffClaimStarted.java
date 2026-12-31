package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/claims/handoff}.
 *
 * @param handoffId claim ticket identifier ({@code clm_...}) passed to {@code /v1/claims/handoff/poll}.
 * @param claimCode short human-enterable claim code ({@code XXXX-YYYY}) for browser confirmation.
 * @param expiresAt handoff expiry Unix timestamp in seconds.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record HandoffClaimStarted(
        @JsonProperty("handoff_id") String handoffId,
        @JsonProperty("claim_code") String claimCode,
        @JsonProperty("expires_at") long expiresAt) {
}
