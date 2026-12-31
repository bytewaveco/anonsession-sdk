package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Signed claims embedded inside an AnonSession anonymous access JWT.
 *
 * @param iss project issuer URL ({@code https://<host>/v1/projects/<project_id>}).
 * @param sub stable canonical principal identifier ({@code prn_...}, 36-char UUIDv7).
 * @param aud target project identifier ({@code prj_...}).
 * @param iat issued-at Unix timestamp in seconds.
 * @param exp expiration Unix timestamp in seconds.
 * @param jti unique JWT identifier ({@code tok_...}).
 * @param anon discriminator marking this JWT as an anonymous session token (always {@code true}).
 * @param sid refresh-token family/session identifier ({@code rfs_...}).
 * @param ctx server-controlled immutable context object stamped into the JWT (max 512 bytes).
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AnonJwtClaims(
        @JsonProperty("iss") String iss,
        @JsonProperty("sub") String sub,
        @JsonProperty("aud") String aud,
        @JsonProperty("iat") long iat,
        @JsonProperty("exp") long exp,
        @JsonProperty("jti") String jti,
        @JsonProperty("anon") boolean anon,
        @JsonProperty("sid") String sid,
        @JsonProperty("ctx") Map<String, Object> ctx) {

    /**
     * Compact constructor ensuring {@code ctx} is always a non-null unmodifiable map.
     */
    public AnonJwtClaims {
        ctx = ctx == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(ctx));
    }
}
