package io.floci.az.services.monitor.activitylog;

import io.quarkus.test.junit.QuarkusTest;
import io.restassured.path.json.JsonPath;
import io.restassured.response.ValidatableResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.isOneOf;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

@QuarkusTest
@DisplayName("Activity Log: a write's request body on its BeginRequest entry and its response body on its EndRequest entry")
class ActivityLogBodiesTest {

    private static final String SUB = "aaaaaaaa-2222-2222-2222-000000000003";
    private static final String SUB_SCOPE = "/subscriptions/" + SUB;
    private static final String RG_SCOPE = SUB_SCOPE + "/resourceGroups/rg-bodies";
    private static final String SA = RG_SCOPE + "/providers/Microsoft.Storage/storageAccounts/bodiessa1";
    private static final String LOGS = SUB_SCOPE
            + "/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01";

    private String since;

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
        since = Instant.now().minusSeconds(60).toString();
    }

    @Test
    void aWriteCarriesItsRequestBodyAsCompactJsonTextOnBeginAndItsResponseBodyOnEnd() {
        String answered = given().header("x-ms-correlation-request-id", "corr-bodies-rg")
                .contentType("application/json")
                .body("{\"location\": \"eastus\",  \"tags\": {\"env\": \"test\"}}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01")
                .then().statusCode(isOneOf(200, 201)).extract().asString();

        ValidatableResponse entries = list("corr-bodies-rg")
                .body("value", hasSize(2))
                .body("value[1].eventName.value", equalTo("BeginRequest"))
                .body("value[1].properties.requestbody", equalTo("{\"location\":\"eastus\",\"tags\":{\"env\":\"test\"}}"))
                .body("value[1].properties", not(hasKey("responseBody")))
                .body("value[0].eventName.value", equalTo("EndRequest"))
                .body("value[0].properties", not(hasKey("requestbody")));
        String responseBody = entries.extract().path("value[0].properties.responseBody");
        assertEquals(JsonPath.from(answered).getMap(""), JsonPath.from(responseBody).getMap(""),
                "the EndRequest entry carries the body the write answered, as JSON text");
    }

    @Test
    void aProviderResourceWriteCarriesBothBodies() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        String answered = given().header("x-ms-correlation-request-id", "corr-bodies-sa")
                .contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"},"
                        + " \"properties\": {\"allowBlobPublicAccess\": true}}")
                .when().put(SA + "?api-version=2023-01-01")
                .then().statusCode(isOneOf(200, 201)).extract().asString();

        ValidatableResponse entries = list("corr-bodies-sa")
                .body("value", hasSize(2))
                .body("value[1].properties.requestbody", equalTo("{\"location\":\"eastus\",\"kind\":\"StorageV2\","
                        + "\"sku\":{\"name\":\"Standard_LRS\"},\"properties\":{\"allowBlobPublicAccess\":true}}"));
        String responseBody = entries.extract().path("value[0].properties.responseBody");
        assertEquals(JsonPath.from(answered).getMap(""), JsonPath.from(responseBody).getMap(""));
    }

    @Test
    void aFailedWriteADeleteAndAnActionCarryNoBodyOnTheirEndRequest() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        given().contentType("application/json")
                .body("{\"location\": \"eastus\", \"kind\": \"StorageV2\", \"sku\": {\"name\": \"Standard_LRS\"}}")
                .when().put(SA + "?api-version=2023-01-01").then().statusCode(isOneOf(200, 201));

        given().header("x-ms-correlation-request-id", "corr-bodies-bad")
                .contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "/providers/Microsoft.Storage/storageAccounts/Bad-Name?api-version=2023-01-01")
                .then().statusCode(400);
        list("corr-bodies-bad")
                .body("value", hasSize(2))
                .body("value[1].properties.requestbody", equalTo("{\"location\":\"eastus\"}"))
                .body("value[0].status.value", equalTo("Failed"))
                .body("value[0].properties", not(hasKey("responseBody")));

        // An action's answer can hold secrets (listKeys): it is not logged.
        given().header("x-ms-correlation-request-id", "corr-bodies-keys")
                .when().post(SA + "/listKeys?api-version=2023-01-01").then().statusCode(200);
        list("corr-bodies-keys")
                .body("value", hasSize(2))
                .body("value[0].properties", not(hasKey("responseBody")))
                .body("value[1].properties", not(hasKey("requestbody")));

        given().header("x-ms-correlation-request-id", "corr-bodies-delete")
                .when().delete(SA + "?api-version=2023-01-01").then().statusCode(isOneOf(200, 204));
        list("corr-bodies-delete")
                .body("value", hasSize(2))
                .body("value[0].properties", not(hasKey("responseBody")))
                .body("value[1].properties", not(hasKey("requestbody")));
    }

    @Test
    void aRoleAssignmentWriteCarriesItsRequestBodyButNoResponseBody() {
        given().contentType("application/json").body("{\"location\": \"eastus\"}")
                .when().put(RG_SCOPE + "?api-version=2021-04-01").then().statusCode(isOneOf(200, 201));
        String roleDefinitionId = SUB_SCOPE
                + "/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7";
        given().header("x-ms-correlation-request-id", "corr-bodies-role")
                .contentType("application/json")
                .body("{\"properties\": {\"roleDefinitionId\": \"" + roleDefinitionId
                        + "\", \"principalId\": \"233c0342-4683-48b2-85af-9ed9fc76277e\"}}")
                .when().put(RG_SCOPE + "/providers/Microsoft.Authorization/roleAssignments/"
                        + "88888888-0000-0000-0000-000000000001?api-version=2022-04-01")
                .then().statusCode(201);

        list("corr-bodies-role")
                .body("value", hasSize(2))
                .body("value[1].properties.requestbody", equalTo("{\"properties\":{\"roleDefinitionId\":\""
                        + roleDefinitionId + "\",\"principalId\":\"233c0342-4683-48b2-85af-9ed9fc76277e\"}}"))
                .body("value[0].status.value", equalTo("Succeeded"))
                .body("value[0].properties", not(hasKey("responseBody")));
    }

    private ValidatableResponse list(String correlationId) {
        return given().when()
                .get(LOGS + "&$filter=eventTimestamp ge '" + since + "' and correlationId eq '" + correlationId + "'")
                .then().statusCode(200);
    }
}
