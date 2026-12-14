package io.floci.az.services.monitor.activitylog;

import io.floci.core.storage.PersistentStorage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

@DisplayName("Activity Log: entries kept for the retention period, in the store the storage mode gives")
class ActivityLogRetentionTest {

    private static final Instant NOW = Instant.parse("2026-12-14T12:00:00Z");
    private static final Duration NINETY_DAYS = Duration.ofDays(90);

    @TempDir
    Path tempDir;

    private static ActivityLog open(Path file, Clock clock, Optional<Integer> capacity) {
        PersistentStorage<String, ActivityLog.Entry> store = new PersistentStorage<>(file, ActivityLog.STORE_TYPE);
        store.load();
        return new ActivityLog(store, capacity, NINETY_DAYS, clock);
    }

    private static Clock at(Instant instant) {
        return Clock.fixed(instant, ZoneOffset.UTC);
    }

    private static ActivityLogEvent event(String id, Instant at) {
        return new ActivityLogEvent(id, "op-" + id, "corr-" + id, at, at, "Administrative", "EndRequest",
            "Microsoft.Storage/storageAccounts/write", "Informational", "Succeeded", "Created", "caller@contoso.com",
            Map.of("appid", "app"), "Microsoft.Storage/storageAccounts/write", "/subscriptions/s/resourceGroups/rg",
            "PUT", "/subscriptions/s/resourceGroups/rg?api-version=2021-04-01", "client", "10.0.0.1",
            "/subscriptions/s/resourceGroups/rg", "Microsoft.Resources/subscriptions/resourceGroups",
            "Microsoft.Resources", "rg", "s", "t",
            Map.of("statusCode", "Created", "responseBody", "{\"id\":\"/subscriptions/s/resourceGroups/rg\"}"));
    }

    private static List<String> ids(ActivityLog log) {
        return log.query(event -> true, Long.MAX_VALUE).stream().map(entry -> entry.event().eventDataId()).toList();
    }

    @Test
    void anEntryOlderThanNinetyDaysIsNoLongerListed() {
        ActivityLog log = open(tempDir.resolve("activity-log.json"), at(NOW), Optional.empty());
        log.record(event("old", NOW.minus(Duration.ofDays(91))));
        log.record(event("recent", NOW.minus(Duration.ofDays(89))));

        assertEquals(List.of("recent"), ids(log));
    }

    @Test
    void entriesAgeOutAsTimePassesAndLeaveTheStore() {
        Path file = tempDir.resolve("activity-log.json");
        ActivityLog log = open(file, at(NOW), Optional.empty());
        log.record(event("first", NOW));
        log.record(event("second", NOW.plus(Duration.ofDays(10))));

        ActivityLog later = open(file, at(NOW.plus(NINETY_DAYS).plus(Duration.ofDays(1))), Optional.empty());
        assertEquals(List.of("second"), ids(later));
        later.record(event("third", NOW.plus(NINETY_DAYS).plus(Duration.ofDays(1))));

        assertEquals(List.of("third", "second"), ids(open(file, at(NOW.plus(NINETY_DAYS)), Optional.empty())),
            "the expired entry was removed from the store, not only hidden");
    }

    @Test
    void entriesSurviveARestartWithTheirSequenceNumbers() {
        Path file = tempDir.resolve("activity-log.json");
        ActivityLog first = open(file, at(NOW), Optional.empty());
        ActivityLogEvent written = event("a", NOW);
        first.record(written);
        first.record(event("b", NOW));

        ActivityLog restarted = open(file, at(NOW), Optional.empty());
        List<ActivityLog.Entry> entries = restarted.query(event -> true, Long.MAX_VALUE);
        assertEquals(List.of(2L, 1L), entries.stream().map(ActivityLog.Entry::sequence).toList());
        assertEquals(written, entries.get(1).event());
        assertEquals(written.id(), entries.get(1).event().id());

        restarted.record(event("c", NOW));
        assertEquals(3L, restarted.query(event -> true, Long.MAX_VALUE).getFirst().sequence(),
            "a page cursor taken before the restart still points at the same entries");
    }

    @Test
    void aCapacityStillBoundsTheLogWhenSet() {
        ActivityLog log = open(tempDir.resolve("activity-log.json"), at(NOW), Optional.of(2));
        log.record(event("a", NOW));
        log.record(event("b", NOW));
        log.record(event("c", NOW));

        assertEquals(List.of("c", "b"), ids(log));
    }

    @Test
    void aResetEmptiesTheStore() {
        Path file = tempDir.resolve("activity-log.json");
        ActivityLog log = open(file, at(NOW), Optional.empty());
        log.record(event("a", NOW));
        log.clear();

        assertEquals(List.of(), ids(open(file, at(NOW), Optional.empty())));
    }
}
