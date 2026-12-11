package io.floci.az.services.monitor;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.http.ContentType;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;

/**
 * Paths into dynamic columns in {@code where} and {@code project}, as the dynamic data type's accessors describe them
 * and as Azure's own AzureActivity sample queries use them ({@code where Authorization_d.action == ...},
 * {@code project VM_Name=Properties_d.resource}).
 */
@QuarkusTest
class KqlDynamicPathTest {

    private static final String API = "?api-version=2023-09-01";
    private static final String RG = "/subscriptions/sub-kql-paths/resourceGroups/rg-kql-paths";
    private static final String WORKSPACE = RG + "/providers/Microsoft.OperationalInsights/workspaces/ws-kql-paths";
    private static final String STREAM = "Custom-Activity_CL";

    private String customerId;

    @BeforeEach
    void ingestTwoRows() {
        given().post("/_floci/state/reset").then().statusCode(200);
        customerId = given().contentType(ContentType.JSON).body(Map.of("location", "eastus"))
            .when().put(WORKSPACE + API)
            .then().statusCode(201)
            .extract().path("properties.customerId");
        String immutableId = given().contentType(ContentType.JSON)
            .body(Map.of("location", "eastus", "properties", Map.of("destinations", Map.of("logAnalytics",
                List.of(Map.of("name", "la", "workspaceResourceId", WORKSPACE))))))
            .when().put(RG + "/providers/Microsoft.Insights/dataCollectionRules/dcr-kql-paths?api-version=2023-03-11")
            .then().statusCode(201)
            .extract().path("properties.immutableId");
        Instant now = Instant.now();
        List<Map<String, Object>> rows = List.of(
            Map.of("TimeGenerated", now.toString(), "Caller", "alice@contoso.com",
                "Authorization_d", Map.of("action", "Microsoft.Compute/virtualMachines/write",
                    "evidence", Map.of("role", "Contributor")),
                "Properties_d", Map.of("resource", "vm-1", "tags", List.of("prod", "web"), "status code", "Created")),
            Map.of("TimeGenerated", now.minusSeconds(60).toString(), "Caller", "bob@contoso.com",
                "Authorization_d", Map.of("action", "Microsoft.Storage/storageAccounts/listKeys/action"),
                "Properties_d", Map.of("resource", "storage-1", "tags", List.of("dev"))));
        given().contentType(ContentType.JSON).body(rows)
            .when().post("/dataCollectionRules/{dcr}/streams/{stream}", immutableId, STREAM)
            .then().statusCode(204);
    }

    @Test
    void whereFiltersOnADottedPath() {
        query("| where Authorization_d.action == \"Microsoft.Compute/virtualMachines/write\" | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("alice@contoso.com"));
    }

    @Test
    void whereFollowsANestedPath() {
        query("| where Authorization_d.evidence.role == 'Contributor' | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("alice@contoso.com"));
    }

    @Test
    void whereTakesTheBracketNotation() {
        query("| where Authorization_d['action'] == 'Microsoft.Storage/storageAccounts/listKeys/action' | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("bob@contoso.com"));
        query("| where Properties_d[\"status code\"] == 'Created' | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("alice@contoso.com"));
    }

    @Test
    void whereIndexesAnArrayFromItsStartOrItsEnd() {
        query("| where Properties_d.tags[0] == 'dev' | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("bob@contoso.com"));
        query("| where Properties_d.tags[-1] == 'web' | project Caller")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", equalTo("alice@contoso.com"));
    }

    @Test
    void aPathToAMissingKeyMatchesNothing() {
        query("| where Authorization_d.evidence.role == 'Owner' | project Caller")
            .body("tables[0].rows", hasSize(0));
    }

    @Test
    void projectNamesAColumnFromAPath() {
        query("| where Authorization_d.action == \"Microsoft.Compute/virtualMachines/write\""
                + " | project VM_Name=Properties_d.resource, Created_By=Caller, Role = Authorization_d['evidence'].role")
            .body("tables[0].columns.name", contains("VM_Name", "Created_By", "Role"))
            .body("tables[0].rows[0]", contains("vm-1", "alice@contoso.com", "Contributor"));
    }

    @Test
    void aProjectedPathToAMissingKeyIsNull() {
        query("| where Caller == 'bob@contoso.com' | project Role=Authorization_d.evidence.role")
            .body("tables[0].rows", hasSize(1))
            .body("tables[0].rows[0][0]", nullValue());
    }

    private ValidatableResponse query(String operators) {
        return given().contentType(ContentType.JSON).body(Map.of("query", STREAM + " " + operators))
            .when().post("/v1/workspaces/{workspaceId}/query", customerId)
            .then().statusCode(200);
    }
}
