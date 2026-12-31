package com.anonsession;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe in-memory {@link TokenStorage} implementation backed by a {@link ConcurrentHashMap}.
 */
public final class MemoryStorage implements TokenStorage {

    private final ConcurrentHashMap<String, String> store = new ConcurrentHashMap<>();

    /**
     * Creates an empty in-memory {@link TokenStorage}.
     */
    public MemoryStorage() {
    }

    @Override
    public String getItem(String key) {
        Objects.requireNonNull(key, "key");
        return store.get(key);
    }

    @Override
    public void setItem(String key, String value) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(value, "value");
        store.put(key, value);
    }

    @Override
    public void removeItem(String key) {
        Objects.requireNonNull(key, "key");
        store.remove(key);
    }
}
