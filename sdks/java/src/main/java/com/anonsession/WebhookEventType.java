package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Event type delivered in the {@code X-AnonSession-Event} webhook header.
 */
public enum WebhookEventType {

    /**
     * Emitted when a new account adopts a guest principal ({@code "principal.promoted"}).
     */
    PRINCIPAL_PROMOTED("principal.promoted"),

    /**
     * Emitted when a guest principal merges into an existing account ({@code "principal.merged"}).
     */
    PRINCIPAL_MERGED("principal.merged"),

    /**
     * Emitted when unclaimed anonymous principals pass their TTL ({@code "principal.expired"}).
     */
    PRINCIPAL_EXPIRED("principal.expired");

    private final String value;

    WebhookEventType(String value) {
        this.value = value;
    }

    /**
     * Returns the wire webhook event type string.
     *
     * @return wire event type value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire webhook event type string into a {@link WebhookEventType}.
     *
     * @param value wire event type string.
     * @return matching {@link WebhookEventType}, or {@code null} if unknown.
     */
    @JsonCreator
    public static WebhookEventType fromValueOrNull(String value) {
        if (value == null) {
            return null;
        }
        for (WebhookEventType type : values()) {
            if (type.value.equals(value)) {
                return type;
            }
        }
        return null;
    }
}
