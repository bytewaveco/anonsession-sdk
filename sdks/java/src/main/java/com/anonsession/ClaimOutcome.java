package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Result of atomically claiming an anonymous principal into a full auth provider account.
 *
 * @param outcome {@link ClaimOutcomeKind#PROMOTED} or {@link ClaimOutcomeKind#MERGED}.
 * @param principalId canonical surviving principal identifier ({@code prn_...}).
 * @param mergedFromPrincipalId previous anonymous principal identifier when merged, or {@code null} when promoted.
 * @param provider auth provider slug (for example {@code "workos"}, {@code "clerk"}, {@code "twitch"}).
 * @param providerUserId user identifier assigned by the upstream auth provider.
 * @param contextJson raw JSON string of server-controlled context attached to the claimed principal.
 * @param shouldWriteExternalId {@code true} when the host backend may persist {@code principalId} to the provider's {@code external_id}.
 * @param idempotentReplay {@code true} when this response is an idempotent replay of an already-completed claim.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ClaimOutcome(
        @JsonProperty("outcome") ClaimOutcomeKind outcome,
        @JsonProperty("principal_id") String principalId,
        @JsonProperty("merged_from_principal_id") String mergedFromPrincipalId,
        @JsonProperty("provider") String provider,
        @JsonProperty("provider_user_id") String providerUserId,
        @JsonProperty("context_json") String contextJson,
        @JsonProperty("should_write_external_id") boolean shouldWriteExternalId,
        @JsonProperty("idempotent_replay") boolean idempotentReplay) {
}
