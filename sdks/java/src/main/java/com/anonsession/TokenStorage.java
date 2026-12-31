package com.anonsession;

/**
 * Thread-safe persistence adapter for opaque refresh tokens in {@link SessionTransport#BEARER}
 * mode.
 */
public interface TokenStorage {

    /**
     * Returns the stored value for {@code key}, or {@code null} when absent.
     *
     * @param key storage key name.
     * @return stored value, or {@code null}.
     */
    String getItem(String key);

    /**
     * Persists {@code value} under {@code key}.
     *
     * @param key storage key name.
     * @param value value to store.
     */
    void setItem(String key, String value);

    /**
     * Deletes any stored value under {@code key}.
     *
     * @param key storage key name.
     */
    void removeItem(String key);
}
