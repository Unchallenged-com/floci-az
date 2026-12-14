package io.floci.az.services.entra;

import io.floci.az.core.JacksonConfig;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.nio.file.Path;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Each configured tenant has its own directory, in Entra's token endpoint and in Graph alike: a user of one
 * tenant signs in there and not in another, and Graph lists the directory of the tenant its token was issued in.
 */
@QuarkusTest
@TestProfile(TenantDirectoriesTest.OtherTenant.class)
class TenantDirectoriesTest {

    static final String DEFAULT_TENANT = "00000000-0000-0000-0000-000000000002";
    static final String OTHER_TENANT = "eeeeeeee-0000-0000-0000-000000000002";
    static final String UNKNOWN_TENANT = "7d3b1f0e-5c4a-4e2b-9a8d-112233445566";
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

    @Inject TenantResolver resolver;

    @Test
    void aConfiguredTenantResolvesToItsOwnDirectory() {
        TenantRef other = new TenantRef(OTHER_TENANT, OTHER_TENANT, true);
        assertEquals(other, resolver.resolve(OTHER_TENANT, null));
        assertEquals(other, resolver.resolve(OTHER_TENANT.toUpperCase(Locale.ROOT), null));
        assertEquals(other, resolver.resolve(null, OTHER_TENANT));
    }

    @Test
    void anUnknownTenantStillReadsTheDefaultDirectory() {
        assertEquals(new TenantRef(UNKNOWN_TENANT, DEFAULT_TENANT, false), resolver.resolve(UNKNOWN_TENANT, null));
    }

    @Test
    void aUserSignsInInTheTenantThatHoldsItAndNotInAnother() throws Exception {
        String token = passwordToken(OTHER_TENANT);
        JsonNode claims = claims(token);
        assertEquals(OTHER_TENANT, claims.path("tid").asString());
        assertEquals(OTHER_USER, claims.path("oid").asString());

        passwordGrant(DEFAULT_TENANT).then().statusCode(400)
                .body("error", is("invalid_grant")).body("error_codes", contains(50126));
    }

    @Test
    void graphListsTheDirectoryOfTheTokensTenant() {
        given().auth().oauth2(passwordToken(OTHER_TENANT))
                .when().get("/v1.0/users")
                .then().statusCode(200)
                .body("value.userPrincipalName", hasItem(OTHER_UPN))
                .body("value.userPrincipalName", not(hasItem(EntraStore.DEV_USER_UPN)));

        given().auth().oauth2(clientToken(DEFAULT_TENANT))
                .when().get("/v1.0/users")
                .then().statusCode(200)
                .body("value.userPrincipalName", hasItem(EntraStore.DEV_USER_UPN))
                .body("value.userPrincipalName", not(hasItem(OTHER_UPN)));
    }

    @Test
    void graphActsInTheDefaultDirectoryWithoutATokenOrForAnUnknownTenant() {
        given().when().get("/v1.0/users")
                .then().statusCode(200)
                .body("value.userPrincipalName", hasItem(EntraStore.DEV_USER_UPN))
                .body("value.userPrincipalName", not(hasItem(OTHER_UPN)));

        given().auth().oauth2(clientToken(UNKNOWN_TENANT))
                .when().get("/v1.0/users")
                .then().statusCode(200)
                .body("value.userPrincipalName", hasItem(EntraStore.DEV_USER_UPN))
                .body("value.userPrincipalName", not(hasItem(OTHER_UPN)));
    }

    @Test
    void graphResolvesAUsersGroupsInTheTokensTenant() {
        given().auth().oauth2(passwordToken(OTHER_TENANT)).contentType("application/json").body("{}")
                .when().post("/v1.0/users/{id}/getMemberGroups", OTHER_USER)
                .then().statusCode(200);

        given().auth().oauth2(passwordToken(OTHER_TENANT)).contentType("application/json").body("{}")
                .when().post("/v1.0/users/{id}/getMemberGroups", EntraStore.DEV_USER_OBJECT_ID)
                .then().statusCode(404);
    }

    private static Response passwordGrant(String tenant) {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "password")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("username", OTHER_UPN)
                .formParam("password", OTHER_PASSWORD)
                .formParam("scope", GRAPH_SCOPE)
                .when().post("/{tenant}/oauth2/v2.0/token", tenant);
    }

    private static String passwordToken(String tenant) {
        return passwordGrant(tenant).then().statusCode(200).extract().path("access_token");
    }

    static String clientToken(String tenant) {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", GRAPH_SCOPE)
                .when().post("/{tenant}/oauth2/v2.0/token", tenant)
                .then().statusCode(200).extract().path("access_token");
    }

    private static JsonNode claims(String token) throws Exception {
        return JacksonConfig.jsonMapper().readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
    }
}
