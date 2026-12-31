package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/claims/handoff/poll}.
 *
 * @param status current status of the PKCE handoff ticket.
 * @param claim completed {@link ClaimOutcome} once {@code status == HandoffStatus.REDEEMED}, otherwise {@code null}.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record HandoffPollResponse(
        @JsonProperty("status") HandoffStatus status,
        @JsonProperty("claim") ClaimOutcome claim) {
}
