package io.floci.az.services.monitor;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * A data collection rule's {@code immutableId} is read-only ("The immutable ID of this data collection rule. This
 * property is READ-ONLY."): the service generates it, and the Logs Ingestion API names the rule by it.
 */
@QuarkusTest
class DataCollectionRuleImmutableIdTest {

    private static final String RG = "/subscriptions/sub-dcr-id/resourceGroups/rg-dcr-id";
    private static final String RULES = RG + "/providers/Microsoft.Insights/dataCollectionRules/";
    private static final String API = "?api-version=2023-03-11";
    private static final String SENT = "dcr-0123456789abcdef0123456789abcdef";

    @BeforeEach
    void reset() {
        given().post("/_floci/state/reset").then().statusCode(200);
    }

    @Test
    void anImmutableIdSentOnCreateIsIgnoredAndOneIsGenerated() {
        String immutableId = putRule("dcr-sent", SENT);

        assertNotEquals(SENT, immutableId);
        given().when().get(RULES + "dcr-sent" + API)
            .then().statusCode(200).body("properties.immutableId", equalTo(immutableId));
        ingest(SENT).statusCode(404);
    }

    @Test
    void aRedeploySendingAnotherImmutableIdKeepsTheGeneratedOne() {
        String immutableId = putRule("dcr-redeploy", null);

        assertEquals(immutableId, putRule("dcr-redeploy", SENT));
    }

    private static String putRule(String name, String sentImmutableId) {
        Map<String, Object> properties = sentImmutableId == null
            ? Map.of("description", "rule")
            : Map.of("description", "rule", "immutableId", sentImmutableId);
        return given().contentType(ContentType.JSON).body(Map.of("location", "eastus", "properties", properties))
            .when().put(RULES + name + API)
            .then().statusCode(201)
            .body("properties.immutableId", startsWith("dcr-"))
            .extract().path("properties.immutableId");
    }

    private static io.restassured.response.ValidatableResponse ingest(String immutableId) {
        return given().contentType(ContentType.JSON).body(List.of(Map.of("Message", "hello")))
            .when().post("/dataCollectionRules/{dcr}/streams/{stream}", immutableId, "Custom-Rule_CL")
            .then();
    }
}
