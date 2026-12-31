package com.anonsession;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * Status of a PKCE cross-context handoff ticket.
 */
public enum HandoffStatus {

    /**
     * Waiting for human confirmation in a browser session.
     */
    PENDING("pending"),

    /**
     * Redeemed and claimed into a full account.
     */
    REDEEMED("redeemed"),

    /**
     * Expired before redemption.
     */
    EXPIRED("expired");

    private final String value;

    HandoffStatus(String value) {
        this.value = value;
    }

    /**
     * Returns the wire status string ({@code "pending"}, {@code "redeemed"}, or {@code "expired"}).
     *
     * @return wire handoff status value.
     */
    @JsonValue
    public String getValue() {
        return value;
    }

    /**
     * Parses a wire handoff status string into a {@link HandoffStatus}.
     *
     * @param value wire handoff status string.
     * @return matching {@link HandoffStatus}.
     * @throws IllegalArgumentException when {@code value} is not recognized.
     */
    @JsonCreator
    public static HandoffStatus fromValue(String value) {
        for (HandoffStatus status : values()) {
            if (status.value.equals(value)) {
                return status;
            }
        }
        throw new IllegalArgumentException("Unsupported handoff status: " + value);
    }
}
