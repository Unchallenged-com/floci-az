package io.floci.az.services.monitor.activitylog;

import io.floci.az.core.tls.ProxyPeerAddresses;
import io.floci.az.core.tls.TlsProxyClients;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.specification.RequestSpecification;
import io.vertx.core.Vertx;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.time.Instant;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.everyItem;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.isOneOf;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The Activity Log's {@code httpRequest.clientIpAddress} for requests that reach floci-az through its TLS proxy,
 * which relays every connection from loopback: the client the proxy accepted; the address a trusted proxy forwards
 * when that client is one; never what an untrusted client claims. Quarkus trusts the TLS proxy's loopback end, so it
 * reads the forwarding headers of every connection; the proxy's client decides whether they count.
 */
@QuarkusTest
@TestProfile(ActivityLogTlsProxyAddressTest.TrustedProxyBehindTls.class)
@DisplayName("Activity Log: the client address behind the TLS proxy")
class ActivityLogTlsProxyAddressTest {

    /** A client the trusted-proxies setting does not name. */
    private static final String UNTRUSTED = "127.0.0.3";
    /** A reverse proxy the trusted-proxies setting names. */
    private static final String TRUSTED = "127.0.0.2";
    private static final String CLIENT = "203.0.113.7";

    public static class TrustedProxyBehindTls implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("quarkus.http.proxy.proxy-address-forwarding", "true",
                    "quarkus.http.proxy.allow-x-forwarded", "true",
                    "quarkus.http.proxy.trusted-proxies", "127.0.0.1,[0:0:0:0:0:0:0:1]," + TRUSTED);
        }
    }

    private static final String SUB = "aaaaaaaa-2222-2222-2222-0000000000f3";
    private static final String RG_SCOPE = "/subscriptions/" + SUB + "/resourceGroups/rg-tls-proxy";
    private static final String LOGS = "/subscriptions/" + SUB
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2017-03-01-preview";

    @TestHTTPResource
    URI endpoint;

    @Inject
    Vertx vertx;

    @Inject
    ProxyPeerAddresses peers;

    private TlsProxyClients.Proxy proxy;

    @BeforeEach
    void setUp() throws Exception {
        assumeTrue(TlsProxyClients.canBind(UNTRUSTED) && TlsProxyClients.canBind(TRUSTED),
                "loopback has no 127.0.0.2 and 127.0.0.3 here");
        given().when().post("/_floci/state/reset").then().statusCode(200);
        proxy = TlsProxyClients.proxy(vertx, peers, endpoint.getPort());
    }

    @AfterEach
    void stopProxy() {
        if (proxy != null) {
            proxy.close();
        }
    }

    @Test
    void aRequestThroughTheTlsProxyHasItsClientsAddress() throws Exception {
        assertClientAddress(UNTRUSTED, null, "corr-tls-client", UNTRUSTED);
    }

    @Test
    void anUntrustedClientOfTheTlsProxyCannotForwardAnAddress() throws Exception {
        assertClientAddress(UNTRUSTED, CLIENT, "corr-tls-untrusted", UNTRUSTED);
    }

    @Test
    void aTrustedProxyBehindTheTlsProxyForwardsItsClient() throws Exception {
        assertClientAddress(TRUSTED, CLIENT, "corr-tls-trusted", CLIENT);
    }

    private void assertClientAddress(String source, String forwardedFor, String correlation, String expected)
            throws Exception {
        String since = Instant.now().minusSeconds(60).toString();
        try (TlsProxyClients.Relay relay = TlsProxyClients.relay(vertx, source, proxy.port())) {
            RequestSpecification request = given().port(relay.port()).header("x-ms-correlation-request-id", correlation);
            if (forwardedFor != null) {
                request.header("X-Forwarded-For", forwardedFor);
            }
            request.contentType("application/json").body("{\"location\": \"eastus\"}")
                    .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        }

        given().when().get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq '" + correlation + "'")
                .then().statusCode(200)
                .body("value", hasSize(2))
                .body("value.httpRequest.clientIpAddress", everyItem(equalTo(expected)));
    }
}
