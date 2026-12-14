package io.floci.az.services.monitor.activitylog;

import io.floci.az.config.EmulatorConfig;
import io.floci.az.core.JacksonConfig;
import io.floci.az.core.Resettable;
import io.floci.core.storage.StorageBackend;
import io.floci.core.storage.StorageFactory;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;

/**
 * The subscription Activity Log: every management-plane write, delete and action the ARM request gate
 * saw, as {@code Administrative} entries, plus the {@code Policy} entries other services record. Kept for
 * {@code floci-az.services.monitor.activity-log.retention-days} (90, as Azure keeps it) in the Monitor service's
 * store, so it survives a restart when that store is on disk; {@code activity-log.capacity}, when set, also bounds
 * the number of entries. Newest last.
 */
@ApplicationScoped
public class ActivityLog implements Resettable {

    private static final Logger LOG = Logger.getLogger(ActivityLog.class);
    private static final ObjectMapper MAPPER = JacksonConfig.jsonMapper();

    /** An entry with the sequence number that orders it, which page cursors refer to. */
    public record Entry(long sequence, ActivityLogEvent event) {
    }

    static final String STORE_FILE = "activity-log.json";
    static final TypeReference<Map<String, Entry>> STORE_TYPE = new TypeReference<>() {};

    /** The entries in sequence order, read from {@link #store} at startup and written through to it. */
    private final Deque<Entry> events = new ArrayDeque<>();
    private final StorageBackend<String, Entry> store;
    private final Optional<Integer> capacity;
    private final Duration retention;
    private final Clock clock;
    private final Event<ActivityLogEvent> recorded;
    private long nextSequence = 1;

    @Inject
    public ActivityLog(EmulatorConfig config, StorageFactory factory, Event<ActivityLogEvent> recorded) {
        this(factory.create("monitor", STORE_FILE, STORE_TYPE), config.services().monitor().activityLog().capacity(),
            Duration.ofDays(config.services().monitor().activityLog().retentionDays()), Clock.systemUTC(), recorded);
    }

    ActivityLog(StorageBackend<String, Entry> store, Optional<Integer> capacity, Duration retention, Clock clock) {
        this(store, capacity, retention, clock, null);
    }

    private ActivityLog(StorageBackend<String, Entry> store, Optional<Integer> capacity, Duration retention, Clock clock,
                        Event<ActivityLogEvent> recorded) {
        this.store = store;
        this.capacity = capacity;
        this.retention = retention;
        this.clock = clock;
        this.recorded = recorded;
        List<Entry> stored = store.scan(key -> true);
        stored.sort(Comparator.comparingLong(Entry::sequence));
        for (Entry entry : stored) {
            events.addLast(entry);
            nextSequence = Math.max(nextSequence, entry.sequence() + 1);
        }
        expire();
    }

    /**
     * Keeps {@code event} and hands it to its observers (the export of the subscription diagnostic settings), once
     * kept and outside the log's lock; an observer that fails is logged, and fails neither the recording nor the
     * request that made it.
     */
    public void record(ActivityLogEvent event) {
        synchronized (this) {
            if (capacity.isPresent() && capacity.get() <= 0) {
                return; // a log that keeps nothing
            }
            Entry entry = new Entry(nextSequence++, event);
            events.addLast(entry);
            store.put(key(entry.sequence()), entry);
            expire();
        }
        if (recorded != null) {
            try {
                recorded.fire(event);
            } catch (RuntimeException e) {
                // An observer's failure is the export's, not the request's that wrote the entry.
                LOG.warnv(e, "Activity Log: an observer failed on the entry {0}", event.eventDataId());
            }
        }
    }

    /**
     * The entries that satisfy {@code filter}, newest first, as the API lists them; {@code before} limits them to
     * entries recorded before that sequence number, so that a page cursor stays stable while new entries arrive.
     */
    public synchronized List<Entry> query(Predicate<ActivityLogEvent> filter, long before) {
        expire();
        List<Entry> out = new ArrayList<>();
        for (Entry entry : events) {
            ActivityLogEvent event = entry.event();
            if (entry.sequence() < before && filter.test(event)) {
                out.add(entry);
            }
        }
        Collections.reverse(out);
        return out;
    }

    public synchronized List<ActivityLogEvent> events() {
        expire();
        List<ActivityLogEvent> out = new ArrayList<>(events.size());
        for (Entry entry : events) {
            out.add(entry.event());
        }
        return out;
    }

    @Override
    public synchronized void clear() {
        events.clear();
        store.clear();
    }

    /**
     * Drops the entries older than the retention period, and the oldest beyond the capacity when one is set, from
     * memory and from the store.
     */
    private void expire() {
        Instant cutoff = clock.instant().minus(retention);
        Set<String> dropped = new HashSet<>();
        while (!events.isEmpty() && (events.peekFirst().event().eventTimestamp().isBefore(cutoff)
                || capacity.isPresent() && events.size() > capacity.get())) {
            dropped.add(key(events.removeFirst().sequence()));
        }
        if (!dropped.isEmpty()) {
            store.deleteAllAtomically(dropped);
        }
    }

    /** The store key of a sequence number, zero-padded so that keys sort as the sequence does. */
    private static String key(long sequence) {
        return String.format(Locale.ROOT, "%019d", sequence);
    }

    /**
     * Records a {@code Policy} category entry for a policy effect that fired on a request, the way Azure
     * writes {@code Microsoft.Authorization/policies/{effect}/action}: a deny or denyAction is {@code Failed} at
     * {@code Error}, an audit {@code Succeeded} at {@code Warning}, anything else {@code Succeeded} at
     * {@code Informational}. {@code policies} carries the definitions involved, serialised as JSON the way
     * the Activity Log stores it. The entry gets an operation id of its own and keeps the request's correlation id,
     * so it lists beside the request's {@code Administrative} entries.
     *
     * @param request  the facts of the evaluated request
     * @param effect   the effect that fired, as the operation name spells it ({@code deny}, {@code denyAction},
     *                 {@code audit}, {@code append})
     * @param policies one map per definition, with the {@code policyDefinitionId}, {@code policyAssignmentId}
     *                 and related keys the Policy event schema lists
     */
    public ActivityLogEvent recordPolicyEffect(RequestFacts request, String effect, List<Map<String, Object>> policies,
                                               String resourceLocation) {
        boolean denied = "deny".equals(effect) || "denyAction".equals(effect);
        String level = switch (effect) {
            case "deny", "denyAction" -> "Error";
            case "audit" -> "Warning";
            default -> "Informational";
        };
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("isComplianceCheck", "False");
        if (resourceLocation != null) {
            properties.put("resourceLocation", resourceLocation);
        }
        properties.put("ancestors", "");
        properties.put("policies", json(policies));
        Instant now = Instant.now();
        ActivityLogEvent event = new ActivityLogEvent(UUID.randomUUID().toString(), UUID.randomUUID().toString(),
            request.correlationId(), now, now, "Policy", "EndRequest",
            "Microsoft.Authorization/policies/" + effect + "/action", level, denied ? "Failed" : "Succeeded",
            "", request.caller(), request.claims(), request.action(), request.resourceId(), request.httpMethod(),
            request.httpUri(), request.clientRequestId(), request.clientIpAddress(), request.resourceId(),
            request.resourceType(), request.resourceProviderName(), request.resourceGroupName(), request.subscriptionId(),
            request.tenantId(), properties);
        record(event);
        return event;
    }

    /** The request-side facts an entry is built from, shared by the Administrative and Policy recorders. */
    public record RequestFacts(String operationId, String correlationId, String caller, Map<String, String> claims,
                               String action, String httpMethod, String httpUri, String clientRequestId,
                               String clientIpAddress, String resourceId, String resourceType,
                               String resourceProviderName, String resourceGroupName, String subscriptionId,
                               String tenantId) {
    }

    static String json(Object value) {
        try {
            return MAPPER.writeValueAsString(value);
        } catch (JacksonException e) {
            throw new IllegalStateException(e);
        }
    }
}
