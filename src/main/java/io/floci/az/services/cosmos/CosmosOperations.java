package io.floci.az.services.cosmos;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * The long-running management writes {@link CosmosArmService} answered {@code 202} for, so their status and result
 * can be polled. The write is done before the {@code 202}, so every operation has succeeded. Kept in memory, the
 * newest {@value #MAX_TRACKED_OPERATIONS} only: an evicted or never-issued id is answered {@code 404}.
 */
final class CosmosOperations {

    static final int MAX_TRACKED_OPERATIONS = 1024;

    /**
     * One operation: the subscription it belongs to, and the status and body its result URL answers; a null body is
     * none.
     */
    record Operation(String subscriptionId, int resultStatus, Map<String, Object> result) {
    }

    private final Map<String, Operation> operations = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Operation> eldest) {
            return size() > MAX_TRACKED_OPERATIONS;
        }
    };

    /**
     * Records a finished write of {@code subscriptionId} whose result URL answers {@code resultStatus} with
     * {@code result}, or with no body when it is null; its id.
     */
    synchronized String issue(String subscriptionId, int resultStatus, Map<String, Object> result) {
        String id = UUID.randomUUID().toString();
        operations.put(id, new Operation(subscriptionId, resultStatus, result));
        return id;
    }

    /** The operation {@code id} of {@code subscriptionId}; under any other subscription it does not exist. */
    synchronized Optional<Operation> get(String subscriptionId, String id) {
        return Optional.ofNullable(operations.get(id.toLowerCase(Locale.ROOT)))
                .filter(operation -> operation.subscriptionId().equalsIgnoreCase(subscriptionId));
    }

    synchronized void clear() {
        operations.clear();
    }
}
