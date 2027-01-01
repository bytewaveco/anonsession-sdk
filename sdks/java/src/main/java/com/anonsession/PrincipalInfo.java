package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Server-side principal record returned by {@code GET /v1/principals/:id} and
 * {@code PATCH /v1/principals/:id/context}.
 *
 * @param id principal identifier ({@code prn_...}).
 * @param projectId owning project identifier ({@code prj_...}).
 * @param status current principal lifecycle status.
 * @param mergedIntoId target canonical principal identifier if merged, otherwise {@code null}.
 * @param contextJson raw JSON string of server-controlled context.
 * @param createdAt creation Unix timestamp in seconds.
 * @param lastSeenAt last-seen Unix timestamp in seconds.
 * @param expiresAt expiry Unix timestamp in seconds for unclaimed anonymous principals.
 * @param claimedAt claim Unix timestamp in seconds, or {@code null} if unclaimed.
 * @param sessionType recorded session type ({@link SessionType#HUMAN} or {@link SessionType#AGENT}), or {@code null} when unknown.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PrincipalInfo(
        @JsonProperty("id") String id,
        @JsonProperty("project_id") String projectId,
        @JsonProperty("status") PrincipalStatus status,
        @JsonProperty("merged_into_id") String mergedIntoId,
        @JsonProperty("context_json") String contextJson,
        @JsonProperty("created_at") long createdAt,
        @JsonProperty("last_seen_at") long lastSeenAt,
        @JsonProperty("expires_at") long expiresAt,
        @JsonProperty("claimed_at") Long claimedAt,
        @JsonProperty("session_type") SessionType sessionType) {

    /**
     * Backward-compatible constructor defaulting {@code sessionType} to {@code null}.
     *
     * @param id principal identifier ({@code prn_...}).
     * @param projectId owning project identifier ({@code prj_...}).
     * @param status current principal lifecycle status.
     * @param mergedIntoId target canonical principal identifier if merged, otherwise {@code null}.
     * @param contextJson raw JSON string of server-controlled context.
     * @param createdAt creation Unix timestamp in seconds.
     * @param lastSeenAt last-seen Unix timestamp in seconds.
     * @param expiresAt expiry Unix timestamp in seconds for unclaimed anonymous principals.
     * @param claimedAt claim Unix timestamp in seconds, or {@code null} if unclaimed.
     */
    public PrincipalInfo(
            String id,
            String projectId,
            PrincipalStatus status,
            String mergedIntoId,
            String contextJson,
            long createdAt,
            long lastSeenAt,
            long expiresAt,
            Long claimedAt) {
        this(id, projectId, status, mergedIntoId, contextJson, createdAt, lastSeenAt, expiresAt, claimedAt, null);
    }
}
