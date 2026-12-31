package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Response payload returned by {@code POST /v1/principals/resolve}.
 *
 * @param found {@code true} when a {@code provider_links} mapping exists for {@code (provider, provider_user_id)}.
 * @param principalId canonical principal identifier ({@code prn_...}) when found, otherwise {@code null}.
 * @param externalIdSynced whether {@code external_id} write-back has been recorded as synced.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record ResolveProviderResponse(
        @JsonProperty("found") boolean found,
        @JsonProperty("principal_id") String principalId,
        @JsonProperty("external_id_synced") boolean externalIdSynced) {
}
