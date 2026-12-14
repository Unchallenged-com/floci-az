package io.floci.az.services.graph;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertFalse;

/** {@code GET v1.0/me} and {@code POST v1.0/me/revokeSignInSessions} for the user a delegated token signed in. */
@QuarkusTest
class GraphMeTest {

    private static final String TOKEN = "/00000000-0000-0000-0000-000000000002/oauth2/v2.0/token";

    private final String userPrincipalName = "me-" + UUID.randomUUID().toString().substring(0, 8) + "@contoso.test";
    private String id;

    @BeforeEach
    void createAUser() {
        id = given().contentType("application/json").body(Map.of(
                        "accountEnabled", true, "displayName", "Signed-in user", "mailNickname", "signedin",
                        "userPrincipalName", userPrincipalName, "givenName", "Signed",
                        "passwordProfile", Map.of("password", "Initial-Passw0rd")))
                .when().post("/v1.0/users").then().statusCode(201).extract().path("id");
    }

    @AfterEach
    void removeIt() {
        given().when().delete("/v1.0/users/" + id).then().statusCode(204);
    }

    private String userToken() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "password").formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("username", userPrincipalName).formParam("password", "Initial-Passw0rd")
                .formParam("scope", "https://graph.microsoft.com/.default").post(TOKEN)
                .then().statusCode(200).extract().path("access_token");
    }

    private static String appToken() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials").formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", "https://graph.microsoft.com/.default").post(TOKEN)
                .then().statusCode(200).extract().path("access_token");
    }

    @Test
    void meIsTheSignedInUserWithTheDefaultProperties() {
        given().auth().oauth2(userToken()).when().get("/v1.0/me").then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#users/$entity"))
                .body("businessPhones", empty())
                .body("displayName", is("Signed-in user"))
                .body("givenName", is("Signed"))
                .body("jobTitle", nullValue())
                .body("userPrincipalName", is(userPrincipalName))
                .body("id", is(id));
    }

    @Test
    void revokeSignInSessionsOnMeRevokesTheSignedInUsersSessions() {
        Instant before = Instant.now().minusSeconds(1);
        given().auth().oauth2(userToken()).when().post("/v1.0/me/revokeSignInSessions").then().statusCode(200)
                .body("'@odata.context'", is("https://graph.microsoft.com/v1.0/$metadata#Edm.Boolean"))
                .body("value", is(true));
        String validFrom = given().queryParam("$select", "signInSessionsValidFromDateTime")
                .when().get("/v1.0/users/" + id).then().statusCode(200)
                .extract().path("signInSessionsValidFromDateTime");
        assertFalse(Instant.parse(validFrom).isBefore(before.minusSeconds(1)));
    }

    @Test
    void meNeedsADelegatedToken() {
        given().auth().oauth2(appToken()).when().get("/v1.0/me").then().statusCode(400)
                .body("error.code", is("BadRequest"))
                .body("error.message", is("/me request is only valid with delegated authentication flow."));
        given().auth().oauth2(appToken()).when().post("/v1.0/me/revokeSignInSessions").then().statusCode(400);
        given().when().get("/v1.0/me").then().statusCode(401)
                .body("error.code", is("InvalidAuthenticationToken"))
                .body("error.message", is("Access token is empty."));
    }
}
