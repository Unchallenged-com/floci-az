package io.floci.az.services.entra;

import io.floci.az.core.JacksonConfig;
import io.quarkus.test.junit.QuarkusTest;
import io.restassured.response.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

import java.util.Base64;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * An access token's version is the target API's choice, not the endpoint's. Learn's app manifest reference:
 * {@code requestedAccessTokenVersion} "changes the version and format of the JWT produced independent of the
 * endpoint or client used to request the access token. The endpoint used, v1.0 or v2.0, is chosen by the client and
 * only impacts the version of id_tokens. [...] If the value is null, this defaults to 1". The access token claims
 * reference: {@code aud} "In v2.0 tokens, this value is always the client ID of the API. In v1.0 tokens, it can be
 * the client ID or the resource URI used in the request." ARM, Key Vault and Graph tokens are 1.0 from the v2.0
 * endpoint.
 */
@QuarkusTest
@DisplayName("Entra: an access token's version and audience follow the target API's registration")
class AccessTokenVersionTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String V2_TOKEN = "/" + TENANT + "/oauth2/v2.0/token";
    private static final String V1_TOKEN = "/" + TENANT + "/oauth2/token";

    @BeforeEach
    void reset() {
        given().when().post("/_floci/state/reset").then().statusCode(200);
    }

    private static String registerApi(String identifierUri, Integer requestedAccessTokenVersion) {
        String api = requestedAccessTokenVersion == null ? "{}"
            : "{\"requestedAccessTokenVersion\": " + requestedAccessTokenVersion + "}";
        return given().contentType("application/json")
            .body("{\"displayName\": \"orders api\", \"identifierUris\": [\"" + identifierUri + "\"], \"api\": " + api + "}")
            .when().post("/v1.0/applications")
            .then().statusCode(201).extract().path("appId");
    }

    private static Response appToken(String endpoint, String parameter, String value) {
        return given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "client_credentials")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
            .formParam(parameter, value)
            .when().post(endpoint)
            .then().statusCode(200).extract().response();
    }

    private static Response userToken(String scope) {
        return given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "password")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("username", EntraStore.DEV_USER_UPN)
            .formParam("password", "whatever")
            .formParam("scope", scope)
            .when().post(V2_TOKEN)
            .then().statusCode(200).extract().response();
    }

    private static JsonNode claims(Response response, String token) {
        String jwt = response.jsonPath().getString(token);
        return JacksonConfig.jsonMapper().readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
    }

    private static void assertVersion1(JsonNode claims) {
        assertEquals("1.0", claims.path("ver").asString());
        assertTrue(claims.path("iss").asString().endsWith("/" + TENANT + "/"), claims.path("iss").asString());
        assertEquals(EntraStore.DEV_CLIENT_ID, claims.path("appid").asString());
        assertFalse(claims.has("azp"), "v1.0 tokens carry appid, not azp");
    }

    @Test
    void armKeyVaultAndGraphAppTokensAreVersion1FromTheV2Endpoint() {
        for (String resource : new String[] {"https://management.azure.com", "https://vault.azure.net",
            "https://graph.microsoft.com"}) {
            JsonNode claims = claims(appToken(V2_TOKEN, "scope", resource + "/.default"), "access_token");
            assertVersion1(claims);
            assertEquals(resource, claims.path("aud").asString());
        }
    }

    @Test
    void aUserTokenForGraphIsVersion1AndNamesTheUserAsVersion1Does() {
        Response response = userToken("openid profile User.Read");
        JsonNode access = claims(response, "access_token");

        assertVersion1(access);
        assertEquals(EntraStore.DEV_USER_UPN, access.path("upn").asString());
        assertFalse(access.has("preferred_username"), "preferred_username is a v2.0 claim");
        // The endpoint still decides the ID token's version.
        JsonNode id = claims(response, "id_token");
        assertEquals("2.0", id.path("ver").asString());
        assertTrue(id.path("iss").asString().endsWith("/" + TENANT + "/v2.0"), id.path("iss").asString());
    }

    @Test
    void anApiThatAsksForVersion2TokensGetsThemFromEitherEndpointWithItsClientIdAsAudience() {
        String apiId = registerApi("api://orders", 2);

        for (Response response : new Response[] {appToken(V2_TOKEN, "scope", "api://orders/.default"),
            appToken(V1_TOKEN, "resource", "api://orders")}) {
            JsonNode claims = claims(response, "access_token");
            assertEquals("2.0", claims.path("ver").asString());
            assertEquals(apiId, claims.path("aud").asString());
            assertTrue(claims.path("iss").asString().endsWith("/" + TENANT + "/v2.0"), claims.path("iss").asString());
            assertEquals(EntraStore.DEV_CLIENT_ID, claims.path("azp").asString());
            assertFalse(claims.has("appid"), "v2.0 tokens carry azp, not appid");
        }

        JsonNode user = claims(userToken("api://orders/Orders.Read"), "access_token");
        assertEquals("2.0", user.path("ver").asString());
        assertEquals(apiId, user.path("aud").asString());
        assertEquals(EntraStore.DEV_USER_UPN, user.path("preferred_username").asString());
    }

    @Test
    void anApiThatLeavesTheVersionUnsetGetsVersion1TokensForTheResourceAsRequested() {
        String apiId = registerApi("api://ledger", null);

        JsonNode byUri = claims(appToken(V2_TOKEN, "scope", "api://ledger/.default"), "access_token");
        assertVersion1(byUri);
        assertEquals("api://ledger", byUri.path("aud").asString());

        JsonNode byClientId = claims(appToken(V2_TOKEN, "scope", apiId + "/.default"), "access_token");
        assertVersion1(byClientId);
        assertEquals(apiId, byClientId.path("aud").asString());
    }

    @Test
    void anApiThatAsksForVersion1TokensGetsThemFromTheV2Endpoint() {
        registerApi("api://billing", 1);

        JsonNode claims = claims(appToken(V2_TOKEN, "scope", "api://billing/.default"), "access_token");
        assertVersion1(claims);
        assertEquals("api://billing", claims.path("aud").asString());
    }
}
