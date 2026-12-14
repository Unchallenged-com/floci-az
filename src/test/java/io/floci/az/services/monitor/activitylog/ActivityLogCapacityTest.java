package io.floci.az.services.monitor.activitylog;

import io.floci.az.config.EmulatorConfig;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@DisplayName("Activity Log: 10000 entries at most by default, and 90 days")
class ActivityLogCapacityTest {

    @Inject
    EmulatorConfig config;

    @Test
    void theLogKeepsTenThousandEntriesForNinetyDaysByDefault() {
        assertEquals(Optional.of(10000), config.services().monitor().activityLog().capacity());
        assertEquals(90, config.services().monitor().activityLog().retentionDays());
    }
}
