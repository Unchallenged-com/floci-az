package io.floci.az.services.graph;

import io.floci.az.services.entra.EntraStore;
import io.floci.az.testing.StrictTokensProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.RestAssured;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;

@QuarkusTest
@TestProfile(StrictTokensProfile.class)
@DisplayName("Graph: parity-overrides.strict-tokens refuses a token Microsoft Graph would not honour")
class GraphStrictTokensTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String USERS = "/v1.0/users";

    private static String tokenFor(String resource) {
        return given().formParam("grant_type", "client_credentials")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
            .formParam("scope", resource + "/.default")
            .when().post("/" + TENANT + "/oauth2/v2.0/token")
            .then().statusCode(200).extract().path("access_token");
    }

    private static String ownBaseUrl() {
        return RestAssured.baseURI + ":" + RestAssured.port;
    }

    @Test
    void aGraphTokenIsServed() {
        for (String resource : new String[] {"https://graph.microsoft.com", "https://graph.microsoft.com/",
            "00000003-0000-0000-c000-000000000000"}) {
            given().auth().oauth2(tokenFor(resource)).when().get(USERS).then().statusCode(200);
        }
    }

    @Test
    void aTokenForTheGraphResourceTheEmulatorsCloudMetadataNamesIsServed() {
        given().auth().oauth2(tokenFor(ownBaseUrl() + "/")).when().get(USERS).then().statusCode(200);
    }

    @Test
    void noAuthorizationHeaderIsAnEmptyAccessToken() {
        given().when().get(USERS)
            .then().statusCode(401)
            .body("error.code", equalTo("InvalidAuthenticationToken"))
            .body("error.message", equalTo("Access token is empty."))
            .body("error.innerError.request-id", notNullValue());
    }

    @Test
    void aTokenTheEmulatorDidNotSignIsInvalidAuthenticationToken() {
        given().header("Authorization", "Bearer fake-token").when().get(USERS)
            .then().statusCode(401)
            .body("error.code", equalTo("InvalidAuthenticationToken"));
    }

    @Test
    void aTokenForAnotherResourceIsInvalidAuthenticationToken() {
        given().auth().oauth2(tokenFor("https://vault.azure.net")).when().get(USERS)
            .then().statusCode(401)
            .body("error.code", equalTo("InvalidAuthenticationToken"))
            .body("error.message", containsString("https://vault.azure.net"));
    }

    @Test
    void namingArmAsTheHostDoesNotMakeAnArmTokenAGraphToken() {
        given().auth().oauth2(tokenFor("https://management.azure.com"))
            .header("Host", "management.azure.com")
            .header("X-Forwarded-Proto", "https")
            .when().get(USERS)
            .then().statusCode(401)
            .body("error.code", equalTo("InvalidAuthenticationToken"));
    }

    @Test
    void aRefusedWriteDoesNotReachItsHandler() {
        given().header("Authorization", "Bearer fake-token").contentType("application/json")
            .body("{\"displayName\": \"refused\", \"mailEnabled\": false, \"mailNickname\": \"refused\","
                + " \"securityEnabled\": true}")
            .when().post("/v1.0/groups")
            .then().statusCode(401);
        given().auth().oauth2(tokenFor("https://graph.microsoft.com"))
            .when().get("/v1.0/groups?$filter=displayName eq 'refused'")
            .then().statusCode(200)
            .body("value.size()", equalTo(0));
    }
}
