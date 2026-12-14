package io.floci.az.services.monitor.activitylog;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.isOneOf;

/**
 * The Activity Log's {@code httpRequest.clientIpAddress} behind a reverse proxy that Quarkus's proxy settings trust:
 * the client address the proxy forwards in {@code X-Forwarded-For}, not the proxy's own.
 */
@QuarkusTest
@TestProfile(ActivityLogForwardedAddressTest.TrustedLoopbackProxy.class)
@DisplayName("Activity Log: the client address a trusted proxy forwards")
class ActivityLogForwardedAddressTest {

    public static class TrustedLoopbackProxy implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("quarkus.http.proxy.proxy-address-forwarding", "true",
                    "quarkus.http.proxy.allow-x-forwarded", "true",
                    "quarkus.http.proxy.trusted-proxies", "127.0.0.1,[::1]");
        }
    }

    private static final String SUB = "aaaaaaaa-2222-2222-2222-0000000000f1";
    private static final String RG_SCOPE = "/subscriptions/" + SUB + "/resourceGroups/rg-forwarded";
    private static final String LOGS = "/subscriptions/" + SUB
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2017-03-01-preview";

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void theAddressATrustedProxyForwardsIsTheClientAddress() {
        String since = Instant.now().minusSeconds(60).toString();
        given().header("X-Forwarded-For", "203.0.113.7")
                .header("x-ms-correlation-request-id", "corr-forwarded")
                .contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));

        given().when().get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq 'corr-forwarded'")
                .then().statusCode(200)
                .body("value", hasSize(2))
                .body("value.httpRequest.clientIpAddress", everyItem(equalTo("203.0.113.7")));
    }
}
