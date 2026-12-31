package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Refresh token transport mode for anonymous sessions.
 */
public enum SessionTransport {

    /**
     * Returns the rotating 32-byte opaque refresh token in JSON for CLIs, extensions, mobile apps,
     * and autonomous agents.
     */
    BEARER("bearer"),

    /**
     * Stores the rotating 32-byte opaque refresh token exclusively in an {@code HttpOnly}
     * {@code as_refresh} cookie.
     */
    COOKIE("cookie");

    private final String value;

    SessionTransport(String value) {
        this.value = value;
    }

    /**
     * Returns the lowercase wire string ({@code "bearer"} or {@code "cookie"}).
     *
     * @return wire transport value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire transport string into a {@link SessionTransport}.
     *
     * @param value lowercase wire transport string.
     * @return matching {@link SessionTransport}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static SessionTransport fromValue(String value) {
        for (SessionTransport transport : values()) {
            if (transport.value.equals(value)) {
                return transport;
            }
        }
        throw new IllegalArgumentException("Unsupported session transport: " + value);
    }
}
