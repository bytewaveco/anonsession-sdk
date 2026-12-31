package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Lifecycle state of an AnonSession principal ({@code prn_...}).
 */
public enum PrincipalStatus {

    /**
     * Active unclaimed anonymous principal.
     */
    ACTIVE("active"),

    /**
     * Promoted onto a newly registered account.
     */
    CLAIMED("claimed"),

    /**
     * Merged into an existing canonical account principal.
     */
    MERGED("merged"),

    /**
     * Passed its TTL without being claimed.
     */
    EXPIRED("expired"),

    /**
     * Explicitly revoked.
     */
    REVOKED("revoked");

    private final String value;

    PrincipalStatus(String value) {
        this.value = value;
    }

    /**
     * Returns the wire lifecycle status string.
     *
     * @return wire status value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire lifecycle status string into a {@link PrincipalStatus}.
     *
     * @param value wire status string.
     * @return matching {@link PrincipalStatus}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static PrincipalStatus fromValue(String value) {
        for (PrincipalStatus status : values()) {
            if (status.value.equals(value)) {
                return status;
            }
        }
        throw new IllegalArgumentException("Unsupported principal status: " + value);
    }
}
