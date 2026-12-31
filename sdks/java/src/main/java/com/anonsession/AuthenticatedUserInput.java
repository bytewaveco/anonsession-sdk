package com.anonsession;

import java.util.Objects;

/**
 * Authenticated user details supplied by your existing auth library (WorkOS, Clerk, Auth0,
 * Spring Security, custom auth, etc.).
 *
 * @param provider stable provider slug stored in {@code provider_links} (for example {@code "workos"}, {@code "clerk"}, {@code "auth0"}).
 * @param userId user identifier assigned by your auth system.
 * @param externalId optional canonical {@code prn_...} identifier stored on your provider's {@code external_id} field; when prefixed with {@code prn_}, {@link AnonSessionServer#resolve} skips {@code /v1/principals/resolve}.
 * @param email optional user email address used for deferred claim receipt verification when {@code emailVerified} is {@code true}.
 * @param emailVerified whether your auth provider has verified ownership of {@code email}.
 * @param orgId optional active organization identifier carried through on the resolved session.
 */
public record AuthenticatedUserInput(
        String provider,
        String userId,
        String externalId,
        String email,
        boolean emailVerified,
        String orgId) {

    /**
     * Compact constructor validating required fields.
     */
    public AuthenticatedUserInput {
        Objects.requireNonNull(provider, "provider");
        Objects.requireNonNull(userId, "userId");
    }

    /**
     * Creates a new builder for {@link AuthenticatedUserInput}.
     *
     * @param provider stable provider slug.
     * @param userId upstream provider user identifier.
     * @return new builder instance.
     */
    public static Builder builder(String provider, String userId) {
        return new Builder(provider, userId);
    }

    /**
     * Builder for {@link AuthenticatedUserInput}.
     */
    public static final class Builder {
        private final String provider;
        private final String userId;
        private String externalId;
        private String email;
        private boolean emailVerified;
        private String orgId;

        private Builder(String provider, String userId) {
            this.provider = Objects.requireNonNull(provider, "provider");
            this.userId = Objects.requireNonNull(userId, "userId");
        }

        /**
         * Sets the optional canonical {@code prn_...} external ID from the provider.
         *
         * @param externalId external identifier, or {@code null}.
         * @return this builder.
         */
        public Builder externalId(String externalId) {
            this.externalId = externalId;
            return this;
        }

        /**
         * Sets the user email address.
         *
         * @param email email address, or {@code null}.
         * @return this builder.
         */
        public Builder email(String email) {
            this.email = email;
            return this;
        }

        /**
         * Sets whether the auth provider verified ownership of the email address.
         *
         * @param emailVerified {@code true} if verified.
         * @return this builder.
         */
        public Builder emailVerified(boolean emailVerified) {
            this.emailVerified = emailVerified;
            return this;
        }

        /**
         * Sets the optional active organization identifier.
         *
         * @param orgId organization identifier, or {@code null}.
         * @return this builder.
         */
        public Builder orgId(String orgId) {
            this.orgId = orgId;
            return this;
        }

        /**
         * Builds an immutable {@link AuthenticatedUserInput}.
         *
         * @return configured {@link AuthenticatedUserInput}.
         */
        public AuthenticatedUserInput build() {
            return new AuthenticatedUserInput(provider, userId, externalId, email, emailVerified, orgId);
        }
    }
}
