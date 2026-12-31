package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Classification of a resolved session precedence outcome.
 */
public enum SessionKind {

    /**
     * Authenticated upstream provider user session.
     */
    AUTHENTICATED("authenticated"),

    /**
     * Locally verified anonymous Bearer JWT session.
     */
    ANONYMOUS("anonymous"),

    /**
     * Neither an authenticated nor an anonymous session is present.
     */
    NONE("none");

    private final String value;

    SessionKind(String value) {
        this.value = value;
    }

    /**
     * Returns the wire session kind string.
     *
     * @return wire session kind value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire session kind string into a {@link SessionKind}.
     *
     * @param value wire session kind string.
     * @return matching {@link SessionKind}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static SessionKind fromValue(String value) {
        for (SessionKind kind : values()) {
            if (kind.value.equals(value)) {
                return kind;
            }
        }
        throw new IllegalArgumentException("Unsupported session kind: " + value);
    }
}
