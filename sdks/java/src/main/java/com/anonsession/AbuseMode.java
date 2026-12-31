package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Per-project abuse-protection policy enforced on public ({@code pk_...}) {@code POST /v1/sessions}
 * requests.
 */
public enum AbuseMode {

    /**
     * Disables mint challenges.
     */
    NONE("none"),

    /**
     * Enables adaptive risk-based challenges.
     */
    ADAPTIVE("adaptive"),

    /**
     * Requires a Cloudflare Turnstile token.
     */
    TURNSTILE("turnstile"),

    /**
     * Requires a stateless SHA-256 Proof-of-Work solution.
     */
    POW("pow"),

    /**
     * Accepts either Turnstile or Proof-of-Work.
     */
    CHALLENGE("challenge");

    private final String value;

    AbuseMode(String value) {
        this.value = value;
    }

    /**
     * Returns the wire string representation.
     *
     * @return wire abuse-mode string.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire abuse-mode string into an {@link AbuseMode}.
     *
     * @param value wire abuse-mode string.
     * @return matching {@link AbuseMode}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static AbuseMode fromValue(String value) {
        for (AbuseMode mode : values()) {
            if (mode.value.equals(value)) {
                return mode;
            }
        }
        throw new IllegalArgumentException("Unsupported abuse mode: " + value);
    }
}
