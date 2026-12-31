package com.anonsession;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonMappingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Signed claims embedded inside an AnonSession anonymous access JWT.
 *
 * @param iss project issuer URL ({@code https://<host>/v1/projects/<project_id>}).
 * @param sub stable canonical principal identifier ({@code prn_...}, 36-char UUIDv7).
 * @param aud target project identifier(s) ({@code prj_...}), normalized from either a JSON string or string array.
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
        @JsonProperty("aud") @JsonDeserialize(using = AudDeserializer.class) List<String> aud,
        @JsonProperty("iat") long iat,
        @JsonProperty("exp") long exp,
        @JsonProperty("jti") String jti,
        @JsonProperty("anon") boolean anon,
        @JsonProperty("sid") String sid,
        @JsonProperty("ctx") Map<String, Object> ctx) {

    /**
     * Compact constructor ensuring {@code aud} and {@code ctx} are always non-null unmodifiable collections.
     */
    public AnonJwtClaims {
        aud = aud == null
                ? Collections.emptyList()
                : Collections.unmodifiableList(new ArrayList<>(aud));
        ctx = ctx == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(new LinkedHashMap<>(ctx));
    }

    static final class AudDeserializer extends JsonDeserializer<List<String>> {
        @Override
        public List<String> deserialize(JsonParser p, DeserializationContext ctxt) throws IOException {
            JsonNode node = p.getCodec().readTree(p);
            if (node == null || node.isNull()) {
                return Collections.emptyList();
            }
            if (node.isTextual()) {
                return List.of(node.asText());
            }
            if (node.isArray()) {
                List<String> out = new ArrayList<>(node.size());
                for (JsonNode item : node) {
                    if (item == null || !item.isTextual()) {
                        throw JsonMappingException.from(p, "JWT aud array elements must be strings");
                    }
                    out.add(item.asText());
                }
                return Collections.unmodifiableList(out);
            }
            throw JsonMappingException.from(p, "JWT aud claim must be a string or string array");
        }
    }
}
