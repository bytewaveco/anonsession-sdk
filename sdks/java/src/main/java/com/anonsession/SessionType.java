package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Self-reported or inferred session type label ({@code "human"} or {@code "agent"}).
 *
 * <p>Treat this as a display/analytics label rather than an authorization signal.
 */
public enum SessionType {

    /**
     * Human visitor session.
     */
    HUMAN("human"),

    /**
     * Autonomous AI agent session.
     */
    AGENT("agent");

    private final String value;

    SessionType(String value) {
        this.value = value;
    }

    /**
     * Returns the lowercase wire string ({@code "human"} or {@code "agent"}).
     *
     * @return wire session type value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire session type string into a {@link SessionType}, returning {@code null} when
     * {@code value} is {@code null} or not a recognized label so older SDKs tolerate future labels.
     *
     * @param value lowercase wire session type string, or {@code null}.
     * @return matching {@link SessionType}, or {@code null} when absent or unrecognized.
     */
    @JsonCreator
    public static SessionType fromValue(String value) {
        if (value == null) {
            return null;
        }
        for (SessionType type : values()) {
            if (type.value.equals(value)) {
                return type;
            }
        }
        return null;
    }
}
