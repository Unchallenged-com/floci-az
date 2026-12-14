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
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.isOneOf;
import static org.hamcrest.Matchers.not;

/**
 * The Activity Log's {@code httpRequest.clientIpAddress} when the peer is not a proxy Quarkus's proxy settings trust:
 * the peer's own address, whatever {@code X-Forwarded-For} it sends.
 */
@QuarkusTest
@TestProfile(ActivityLogUntrustedForwardedAddressTest.OtherTrustedProxy.class)
@DisplayName("Activity Log: an untrusted peer's X-Forwarded-For is ignored")
class ActivityLogUntrustedForwardedAddressTest {

    public static class OtherTrustedProxy implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("quarkus.http.proxy.proxy-address-forwarding", "true",
                    "quarkus.http.proxy.allow-x-forwarded", "true",
                    "quarkus.http.proxy.trusted-proxies", "192.0.2.10");
        }
    }

    private static final String SUB = "aaaaaaaa-2222-2222-2222-0000000000f2";
    private static final String RG_SCOPE = "/subscriptions/" + SUB + "/resourceGroups/rg-untrusted";
    private static final String LOGS = "/subscriptions/" + SUB
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2017-03-01-preview";

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void anUntrustedPeerKeepsItsOwnAddress() {
        String since = Instant.now().minusSeconds(60).toString();
        given().header("X-Forwarded-For", "203.0.113.7")
                .header("x-ms-correlation-request-id", "corr-untrusted")
                .contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));

        given().when().get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq 'corr-untrusted'")
                .then().statusCode(200)
                .body("value", hasSize(2))
                .body("value.httpRequest.clientIpAddress", everyItem(isOneOf("127.0.0.1", "0:0:0:0:0:0:0:1")))
                .body("value.httpRequest.clientIpAddress", everyItem(not("203.0.113.7")));
    }
}
