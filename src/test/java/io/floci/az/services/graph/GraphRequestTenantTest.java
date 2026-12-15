package io.floci.az.services.graph;

import io.floci.az.services.entra.EntraStore;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.notNullValue;

/**
 * Graph's user writes, {@code /me} and a service principal's own routes act in the directory of the tenant the
 * request's token was issued in, as its listings do: a configured tenant's user and principal are read and written
 * there, and are not found from the default tenant.
 */
@QuarkusTest
@TestProfile(GraphRequestTenantTest.OtherTenant.class)
class GraphRequestTenantTest {

    private static final String DEFAULT_TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String OTHER_TENANT = "eeeeeeee-0000-0000-0000-000000000002";
    private static final String OTHER_USER = "eeeeeeee-1111-1111-1111-000000000001";
    private static final String OTHER_UPN = "reader@other.example";
    private static final String OTHER_PASSWORD = "other-tenant-development-only";
    private static final String GRAPH_SCOPE = "https://graph.microsoft.com/.default";

    public static class OtherTenant implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "floci-az.tenants[0].id", OTHER_TENANT,
                    "floci-az.services.entra.validate-user-credentials", "true",
                    "floci-az.services.entra.seed-file",
                    Path.of("src/test/resources/entra/other-tenant-directory-seed.json").toAbsolutePath().toString());
        }
    }

    @Test
    void meIsTheSignedInUserOfTheTokensTenant() {
        given().auth().oauth2(otherUserToken())
                .when().get("/v1.0/me")
                .then().statusCode(200)
                .body("id", is(OTHER_USER))
                .body("userPrincipalName", is(OTHER_UPN));
    }

    @Test
    void aUserIsReadAndUpdatedInTheTokensTenantAndNotFoundFromTheDefaultOne() {
        given().auth().oauth2(otherUserToken())
                .when().get("/v1.0/users/{id}", OTHER_USER)
                .then().statusCode(200)
                .body("userPrincipalName", is(OTHER_UPN));
        given().auth().oauth2(otherUserToken()).contentType("application/json")
                .body(Map.of("jobTitle", "Auditor"))
                .when().patch("/v1.0/users/{id}", OTHER_UPN)
                .then().statusCode(204);
        given().auth().oauth2(otherUserToken())
                .when().get("/v1.0/users/{id}", OTHER_USER)
                .then().body("jobTitle", is("Auditor"));

        given().auth().oauth2(defaultClientToken())
                .when().get("/v1.0/users/{id}", OTHER_USER)
                .then().statusCode(404);
    }

    @Test
    void aUserCreatedWithATokenOfTheTenantIsCreatedInIt() {
        String upn = "created-" + UUID.randomUUID().toString().substring(0, 8) + "@other.example";
        given().auth().oauth2(otherUserToken()).contentType("application/json")
                .body(Map.of(
                        "accountEnabled", true,
                        "displayName", "Created in the other tenant",
                        "mailNickname", upn.substring(0, upn.indexOf('@')),
                        "userPrincipalName", upn,
                        "passwordProfile", Map.of("password", "Created-In-Other-1")))
                .when().post("/v1.0/users")
                .then().statusCode(201);

        given().auth().oauth2(otherUserToken())
                .when().get("/v1.0/users")
                .then().body("value.userPrincipalName", hasItem(upn));
        given().auth().oauth2(defaultClientToken())
                .when().get("/v1.0/users")
                .then().body("value.userPrincipalName", not(hasItem(upn)));
    }

    @Test
    void sessionsAreRevokedInTheTokensTenant() {
        given().auth().oauth2(otherUserToken())
                .when().post("/v1.0/users/{id}/revokeSignInSessions", OTHER_USER)
                .then().statusCode(200)
                .body("value", is(true));
        given().auth().oauth2(otherUserToken()).queryParam("$select", "signInSessionsValidFromDateTime")
                .when().get("/v1.0/users/{id}", OTHER_USER)
                .then().body("signInSessionsValidFromDateTime", notNullValue());

        given().auth().oauth2(defaultClientToken())
                .when().post("/v1.0/users/{id}/revokeSignInSessions", OTHER_USER)
                .then().statusCode(404);
    }

    @Test
    void aServicePrincipalOfTheTenantIsReadAndUpdatedThereAndNotFoundFromTheDefaultOne() {
        String token = otherUserToken();
        Response app = given().auth().oauth2(token).contentType("application/json")
                .body(Map.of("displayName", "other-tenant-principal"))
                .when().post("/v1.0/applications")
                .then().statusCode(201).extract().response();
        String appId = app.path("appId");
        String id = given().auth().oauth2(token).queryParam("$filter", "appId eq '" + appId + "'")
                .when().get("/v1.0/servicePrincipals")
                .then().statusCode(200).extract().path("value[0].id");

        given().auth().oauth2(token)
                .when().get("/v1.0/servicePrincipals/{id}", id)
                .then().statusCode(200)
                .body("appId", is(appId));
        given().auth().oauth2(token)
                .when().get("/v1.0/servicePrincipals(appId='" + appId + "')")
                .then().statusCode(200)
                .body("id", is(id));
        given().auth().oauth2(token).contentType("application/json")
                .body(Map.of("accountEnabled", false))
                .when().patch("/v1.0/servicePrincipals/{id}", id)
                .then().statusCode(204);
        given().auth().oauth2(token)
                .when().get("/v1.0/servicePrincipals/{id}", id)
                .then().body("accountEnabled", is(false));

        given().auth().oauth2(defaultClientToken())
                .when().get("/v1.0/servicePrincipals/{id}", id)
                .then().statusCode(404);
    }

    private static String otherUserToken() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "password")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("username", OTHER_UPN)
                .formParam("password", OTHER_PASSWORD)
                .formParam("scope", GRAPH_SCOPE)
                .when().post("/{tenant}/oauth2/v2.0/token", OTHER_TENANT)
                .then().statusCode(200).extract().path("access_token");
    }

    private static String defaultClientToken() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", GRAPH_SCOPE)
                .when().post("/{tenant}/oauth2/v2.0/token", DEFAULT_TENANT)
                .then().statusCode(200).extract().path("access_token");
    }
}
