package io.floci.az.services.monitor.activitylog;

import io.floci.az.config.EmulatorConfig;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import jakarta.inject.Inject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@TestProfile(ActivityLogUnboundedTest.NoCapacity.class)
@DisplayName("Activity Log: a capacity set empty leaves the log bounded by its retention alone")
class ActivityLogUnboundedTest {

    public static class NoCapacity implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.services.monitor.activity-log.capacity", "");
        }
    }

    @Inject
    EmulatorConfig config;

    @Test
    void anEmptyCapacityIsNoCapacity() {
        assertEquals(Optional.empty(), config.services().monitor().activityLog().capacity());
    }
}
