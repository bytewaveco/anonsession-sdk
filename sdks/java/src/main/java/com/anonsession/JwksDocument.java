package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Collections;
import java.util.List;

/**
 * JSON Web Key Set (JWKS) document returned by {@code /.well-known/jwks.json}.
 *
 * @param keys active and retiring public keys published for the project.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record JwksDocument(
        @JsonProperty("keys") List<JwkKey> keys) {

    /**
     * Compact constructor ensuring {@code keys} is always a non-null unmodifiable list.
     */
    public JwksDocument {
        keys = keys == null ? Collections.emptyList() : List.copyOf(keys);
    }
}
