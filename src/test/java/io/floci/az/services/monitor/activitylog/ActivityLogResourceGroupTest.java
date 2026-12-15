package io.floci.az.services.monitor.activitylog;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.path.json.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.isOneOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A resource group's entries as Resource Manager records them: {@code resourcegroups} in lower case, and a delete
 * that answers {@code 202} logged as {@code Accepted}, then {@code Succeeded} once the group is gone.
 */
@QuarkusTest
@TestProfile(ActivityLogResourceGroupTest.LongRunningDelete.class)
@DisplayName("Activity Log: a resource group's write and its long-running delete")
class ActivityLogResourceGroupTest {

    public static class LongRunningDelete implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.resource-group-delete", "true");
        }
    }

    private static final String SUB = "aaaaaaaa-2222-2222-2222-000000002258";
    private static final String RG = "rgMonitor624";
    private static final String GROUP = "/subscriptions/" + SUB + "/resourceGroups/" + RG;
    private static final String RECORDED_ID = "/subscriptions/" + SUB + "/resourcegroups/" + RG;
    private static final String LOGS = "/subscriptions/" + SUB
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01";

    private String since;

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
        since = Instant.now().minusSeconds(60).toString();
    }

    private void createGroup(String correlationId) {
        given().header("x-ms-correlation-request-id", correlationId)
                .contentType("application/json").body("{\"location\": \"eastus2\"}")
                .when().put(GROUP + "?api-version=2022-09-01").then().statusCode(isOneOf(200, 201));
    }

    @Test
    void aResourceGroupWriteSpellsResourcegroupsInLowerCase() {
        createGroup("corr-rg-write");

        List<Map<String, Object>> entries = list("corr-rg-write");
        assertEquals(2, entries.size());
        for (Map<String, Object> entry : entries) {
            assertEquals("Microsoft.Resources/subscriptions/resourcegroups/write", value(entry, "operationName"));
            assertEquals("Microsoft.Resources/subscriptions/resourcegroups", value(entry, "resourceType"));
            assertEquals(RECORDED_ID, entry.get("resourceId"));
            assertEquals(RG, entry.get("resourceGroupName"));
            assertEquals(Map.of("action", "Microsoft.Resources/subscriptions/resourcegroups/write",
                    "scope", RECORDED_ID), entry.get("authorization"));
            assertEquals(RECORDED_ID, properties(entry).get("entity"));
            assertEquals("Microsoft.Resources/subscriptions/resourcegroups/write", properties(entry).get("message"));
            assertTrue(String.valueOf(entry.get("id")).startsWith(RECORDED_ID + "/events/"));
        }
    }

    @Test
    void aDeleteAnswered202IsLoggedAcceptedThenSucceeded() {
        createGroup("corr-rg-create");
        given().header("x-ms-correlation-request-id", "corr-rg-delete")
                .when().delete(GROUP + "?api-version=2022-09-01").then().statusCode(202);

        List<Map<String, Object>> entries = list("corr-rg-delete");
        assertEquals(3, entries.size());
        Map<String, Object> begin = only(entries, "Started");
        Map<String, Object> accepted = only(entries, "Accepted");
        Map<String, Object> succeeded = only(entries, "Succeeded");

        assertEquals("BeginRequest", value(begin, "eventName"));
        assertEquals("EndRequest", value(accepted, "eventName"));
        assertEquals("Accepted", value(accepted, "subStatus"));
        assertEquals("Accepted (HTTP Status Code: 202)",
                ((Map<?, ?>) accepted.get("subStatus")).get("localizedValue"));
        assertEquals(List.of("statusCode", "serviceRequestId", "eventCategory", "entity", "message", "hierarchy"),
                List.copyOf(properties(accepted).keySet()), "the recorded Accepted entry's properties, in order");
        assertEquals("Accepted", properties(accepted).get("statusCode"));
        assertNull(properties(accepted).get("serviceRequestId"));
        assertEquals("DELETE", ((Map<?, ?>) accepted.get("httpRequest")).get("method"));
        assertEquals(begin.get("operationId"), accepted.get("operationId"));

        assertEquals("EndRequest", value(succeeded, "eventName"));
        assertEquals("Informational", succeeded.get("level"));
        assertEquals("", value(succeeded, "subStatus"));
        assertEquals(List.of("statusCode", "eventCategory", "entity", "message", "hierarchy"),
                List.copyOf(properties(succeeded).keySet()), "the recorded completion has no serviceRequestId");
        assertEquals("OK", properties(succeeded).get("statusCode"));
        assertFalse(succeeded.containsKey("httpRequest"), "the completion is not a request");
        assertNotEquals(accepted.get("operationId"), succeeded.get("operationId"));
        assertEquals("Microsoft.Resources/subscriptions/resourcegroups/delete", value(succeeded, "operationName"));
        assertEquals(RECORDED_ID, succeeded.get("resourceId"));
        assertEquals(accepted.get("caller"), succeeded.get("caller"));
        assertEquals(accepted.get("authorization"), succeeded.get("authorization"));
        assertTrue(Instant.parse((String) succeeded.get("eventTimestamp"))
                .compareTo(Instant.parse((String) accepted.get("eventTimestamp"))) >= 0);
    }

    @Test
    void withoutACorrelationIdFromTheClientAWritesEntriesTakeTheCorrelationIdTheyAreLoggedUnderAsOperationId() {
        given().contentType("application/json").body("{\"location\": \"eastus2\"}")
                .when().put(GROUP + "?api-version=2022-09-01").then().statusCode(isOneOf(200, 201));

        List<Map<String, Object>> entries = listGroup();
        assertEquals(2, entries.size());
        Object correlationId = entries.get(0).get("correlationId");
        for (Map<String, Object> entry : entries) {
            assertEquals(correlationId, entry.get("correlationId"));
            assertEquals(correlationId, entry.get("operationId"),
                    "the recorded write's operationId is its correlationId");
        }
    }

    @Test
    void withoutACorrelationIdFromTheClientADeletesCompletionAloneHasAnotherOperationId() {
        createGroup("corr-rg-create-2");
        given().when().delete(GROUP + "?api-version=2022-09-01").then().statusCode(202);

        List<Map<String, Object>> entries = listGroup().stream()
                .filter(e -> value(e, "operationName").equals("Microsoft.Resources/subscriptions/resourcegroups/delete"))
                .toList();
        assertEquals(3, entries.size());
        Map<String, Object> begin = only(entries, "Started");
        Map<String, Object> accepted = only(entries, "Accepted");
        Map<String, Object> succeeded = only(entries, "Succeeded");
        Object correlationId = begin.get("correlationId");
        assertEquals(correlationId, begin.get("operationId"));
        assertEquals(correlationId, accepted.get("operationId"));
        assertEquals(correlationId, succeeded.get("correlationId"));
        assertNotEquals(correlationId, succeeded.get("operationId"), "the recorded completion has an id of its own");
    }

    private static Map<String, Object> only(List<Map<String, Object>> entries, String status) {
        List<Map<String, Object>> matching = entries.stream().filter(e -> status.equals(value(e, "status"))).toList();
        assertEquals(1, matching.size(), "one " + status + " entry");
        return matching.get(0);
    }

    private static Object value(Map<String, Object> entry, String field) {
        return ((Map<?, ?>) entry.get(field)).get("value");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> properties(Map<String, Object> entry) {
        return (Map<String, Object>) entry.get("properties");
    }

    private List<Map<String, Object>> listGroup() {
        String body = given().when()
                .get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and resourceGroupName eq '" + RG + "'")
                .then().statusCode(200).extract().asString();
        return JsonPath.from(body).getList("value");
    }

    private List<Map<String, Object>> list(String correlationId) {
        String body = given().when()
                .get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq '" + correlationId + "'")
                .then().statusCode(200).extract().asString();
        return JsonPath.from(body).getList("value");
    }
}
