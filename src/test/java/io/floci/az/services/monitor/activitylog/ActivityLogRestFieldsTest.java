package io.floci.az.services.monitor.activitylog;

import io.quarkus.test.junit.QuarkusTest;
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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
@DisplayName("Activity Log: the properties a listed Administrative entry carries")
class ActivityLogRestFieldsTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String SUB = "aaaaaaaa-2222-2222-2222-000000000045";
    private static final String SUB_SCOPE = "/subscriptions/" + SUB;
    private static final String RG_SCOPE = SUB_SCOPE + "/resourceGroups/rg-fields";
    private static final String SA = RG_SCOPE + "/providers/Microsoft.Storage/storageAccounts/fieldssa1";
    private static final String MG_API = "?api-version=2023-04-01";
    private static final String LOGS = SUB_SCOPE
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01";
    private static final String GUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}";

    private String since;

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
        since = Instant.now().minusSeconds(60).toString();
    }

    @Test
    void aResourceGroupWriteCarriesTheFieldsResourceManagerAddsAndNoServiceRequestId() {
        given().contentType("application/json").body("{}")
                .when().put("/providers/Microsoft.Management/managementGroups/mg-fields" + MG_API).then().statusCode(200);
        given().when().put("/providers/Microsoft.Management/managementGroups/mg-fields/subscriptions/" + SUB + MG_API)
                .then().statusCode(200);
        given().header("x-ms-correlation-request-id", "corr-fields-rg")
                .contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));

        List<Map<String, Object>> entries = list("corr-fields-rg");
        assertEquals(2, entries.size());
        Map<String, Object> end = properties(entries.get(0));
        Map<String, Object> begin = properties(entries.get(1));
        String hierarchy = TENANT + "/mg-fields/" + SUB;

        assertEquals(List.of("requestbody", "eventCategory", "entity", "message", "hierarchy"),
                List.copyOf(begin.keySet()), "the order a recorded BeginRequest entry lists them in");
        assertEquals(List.of("statusCode", "serviceRequestId", "responseBody", "eventCategory", "entity", "message",
                "hierarchy"), List.copyOf(end.keySet()), "the order a recorded EndRequest entry lists them in");
        for (Map<String, Object> properties : List.of(begin, end)) {
            assertEquals("Administrative", properties.get("eventCategory"));
            assertEquals(entries.get(0).get("resourceId"), properties.get("entity"));
            assertEquals(((Map<?, ?>) entries.get(0).get("operationName")).get("value"), properties.get("message"));
            assertEquals(hierarchy, properties.get("hierarchy"));
        }
        assertNull(end.get("serviceRequestId"), "Resource Manager serves the write itself: no provider request id");
    }

    @Test
    void aRoleAssignmentWriteHasANullServiceRequestId() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        given().header("x-ms-correlation-request-id", "corr-fields-role")
                .contentType("application/json")
                .body("{\"properties\": {\"roleDefinitionId\": \"" + SUB_SCOPE
                        + "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7\","
                        + " \"principalId\": \"233c0342-4683-48b2-85af-9ed9fc76277e\"}}")
                .when().put(RG_SCOPE + "/providers/Microsoft.Authorization/roleAssignments/"
                        + "88888888-0000-0000-0000-000000000045?api-version=2022-04-01")
                .then().statusCode(201);

        List<Map<String, Object>> entries = list("corr-fields-role");
        Map<String, Object> end = properties(entries.get(0));
        assertTrue(end.containsKey("serviceRequestId"));
        assertNull(end.get("serviceRequestId"));
        assertEquals("Microsoft.Authorization/roleAssignments/write", end.get("message"));
        assertEquals(TENANT + "/" + SUB, end.get("hierarchy"),
                "a subscription placed nowhere sits under the tenant root group, named after the tenant");
    }

    @Test
    void aProviderWriteHasTheProvidersRequestId() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        given().header("x-ms-correlation-request-id", "corr-fields-sa")
                .contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"}}")
                .when().put(SA + "?api-version=2023-01-01").then().statusCode(isOneOf(200, 201));

        List<Map<String, Object>> entries = list("corr-fields-sa");
        Map<String, Object> end = properties(entries.get(0));
        assertTrue(String.valueOf(end.get("serviceRequestId")).matches(GUID));
        assertEquals("Administrative", end.get("eventCategory"));
        assertEquals(SA, end.get("entity"));
        assertEquals("Microsoft.Storage/storageAccounts/write", end.get("message"));
        assertFalse(properties(entries.get(1)).containsKey("serviceRequestId"), "a BeginRequest entry has none");
    }

    @Test
    void aFailedWriteCarriesTheFieldsToo() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        given().header("x-ms-correlation-request-id", "corr-fields-bad")
                .contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "/providers/Microsoft.Storage/storageAccounts/Bad-Name?api-version=2023-01-01")
                .then().statusCode(400);

        Map<String, Object> end = properties(list("corr-fields-bad").get(0));
        assertEquals("Administrative", end.get("eventCategory"));
        assertEquals("Microsoft.Storage/storageAccounts/write", end.get("message"));
        assertEquals(TENANT + "/" + SUB, end.get("hierarchy"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> properties(Map<String, Object> entry) {
        return (Map<String, Object>) entry.get("properties");
    }

    private List<Map<String, Object>> list(String correlationId) {
        String body = given().when()
                .get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq '" + correlationId + "'")
                .then().statusCode(200).extract().asString();
        return JsonPath.from(body).getList("value");
    }
}
