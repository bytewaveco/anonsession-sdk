package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Account-upgrade claim ceremony mode supported by {@code POST /v1/claims/complete}.
 */
public enum ClaimMode {

    /**
     * Same-browser OAuth redirect flow (Flow A).
     */
    REDIRECT("redirect"),

    /**
     * In-page modal / embedded signup flow (Flow B).
     */
    EMBEDDED("embedded"),

    /**
     * Cross-context PKCE handoff flow for CLIs, extensions, agents, and mobile apps (Flow C).
     */
    HANDOFF("handoff"),

    /**
     * Long-lived receipt email or SMS deferred claim flow (Flow D).
     */
    DEFERRED("deferred");

    private final String value;

    ClaimMode(String value) {
        this.value = value;
    }

    /**
     * Returns the wire claim mode string.
     *
     * @return wire claim mode value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire claim mode string into a {@link ClaimMode}.
     *
     * @param value wire claim mode string.
     * @return matching {@link ClaimMode}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static ClaimMode fromValue(String value) {
        for (ClaimMode mode : values()) {
            if (mode.value.equals(value)) {
                return mode;
            }
        }
        throw new IllegalArgumentException("Unsupported claim mode: " + value);
    }
}
