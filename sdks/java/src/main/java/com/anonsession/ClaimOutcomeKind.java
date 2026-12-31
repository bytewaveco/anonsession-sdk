package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Outcome kind indicating whether a claim promoted a new account or merged into an existing one.
 */
public enum ClaimOutcomeKind {

    /**
     * A brand-new account adopted the guest {@code principal_id} with zero row migration.
     */
    PROMOTED("promoted"),

    /**
     * A guest session linked into an existing account and application rows should be re-parented.
     */
    MERGED("merged");

    private final String value;

    ClaimOutcomeKind(String value) {
        this.value = value;
    }

    /**
     * Returns the wire outcome string ({@code "promoted"} or {@code "merged"}).
     *
     * @return wire outcome value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire outcome string into a {@link ClaimOutcomeKind}.
     *
     * @param value wire outcome string.
     * @return matching {@link ClaimOutcomeKind}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static ClaimOutcomeKind fromValue(String value) {
        for (ClaimOutcomeKind kind : values()) {
            if (kind.value.equals(value)) {
                return kind;
            }
        }
        throw new IllegalArgumentException("Unsupported claim outcome kind: " + value);
    }
}
