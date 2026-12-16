package io.floci.az.services.entra;

import io.floci.az.core.JacksonConfig;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A delegated access token names the resource it was requested for, not the client that requested it. Learn's access
 * token reference: {@code aud} "Identifies the intended audience of the token. [...] In v1.0 tokens, it can be the
 * client ID or the resource URI used in the request." ARM, Key Vault and Graph take v1.0 tokens whatever the endpoint,
 * and Azure CLI user tokens recorded in Activity Log claims in 2026 carry {@code https://management.core.windows.net/}
 * or {@code https://management.azure.com}, as the CLI asked for them.
 */
@QuarkusTest
@TestProfile(DelegatedTokenAudienceTest.StrictTokens.class)
@DisplayName("Entra: a delegated v2.0 access token's audience is the requested resource")
class DelegatedTokenAudienceTest {

    public static class StrictTokens implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of("floci-az.parity-overrides.strict-tokens", "true");
        }
    }

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String TOKEN = "/" + TENANT + "/oauth2/v2.0/token";
    private static final String REDIRECT = "https://app.local/callback";
    private static final String VERIFIER = "a-valid-pkce-verifier-with-at-least-43-characters-long";
    private static final String ARM_API = "/subscriptions?api-version=2024-03-01";

    private static Response password(String scope) {
        return given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "password")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("username", EntraStore.DEV_USER_UPN)
            .formParam("password", "whatever")
            .formParam("scope", scope)
            .when().post(TOKEN)
            .then().statusCode(200).extract().response();
    }

    private static Response authorizationCode(String scope) throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
            .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        String location = given().redirects().follow(false)
            .queryParam("client_id", EntraStore.DEV_CLIENT_ID).queryParam("redirect_uri", REDIRECT)
            .queryParam("response_type", "code").queryParam("scope", scope)
            .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256")
            .get("/" + TENANT + "/oauth2/v2.0/authorize").then().statusCode(302).extract().header("Location");
        String code = URI.create(location).getQuery().substring("code=".length());
        return given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "authorization_code")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("redirect_uri", REDIRECT)
            .formParam("code", code)
            .formParam("code_verifier", VERIFIER)
            .when().post(TOKEN)
            .then().statusCode(200).extract().response();
    }

    private static Object audience(Response tokenResponse) throws Exception {
        String jwt = tokenResponse.jsonPath().getString("access_token");
        return JacksonConfig.jsonMapper().readValue(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), Map.class)
            .get("aud");
    }

    @Test
    void thePasswordGrantNamesTheResourceTheAzureCliAsksFor() throws Exception {
        Response token = password("https://management.core.windows.net//.default openid profile offline_access");

        assertEquals("https://management.core.windows.net/", audience(token));
        given().auth().oauth2(token.jsonPath().getString("access_token")).when().get(ARM_API)
            .then().statusCode(200);
    }

    @Test
    void thePasswordGrantDropsTheScopesPermissionFromTheResource() throws Exception {
        assertEquals("https://management.azure.com", audience(password("https://management.azure.com/user_impersonation")));
        assertEquals("api://resource", audience(password("openid api://resource/user_impersonation")));
    }

    @Test
    void aScopeWithoutAResourceIsMicrosoftGraphs() throws Exception {
        assertEquals("https://graph.microsoft.com", audience(password("User.Read")));
        assertEquals("https://graph.microsoft.com", audience(password("openid profile")));
    }

    @Test
    void theAuthorizationCodeGrantNamesTheResourceTheCodeWasIssuedFor() throws Exception {
        Response token = authorizationCode("openid https://management.azure.com/.default");

        assertEquals("https://management.azure.com", audience(token));
        given().auth().oauth2(token.jsonPath().getString("access_token")).when().get(ARM_API)
            .then().statusCode(200);
    }

    @Test
    void aRefreshedTokenNamesTheResourceItIsRedeemedFor() throws Exception {
        String refreshToken = password("https://management.azure.com/.default openid offline_access")
            .jsonPath().getString("refresh_token");

        Response refreshed = given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "refresh_token")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("refresh_token", refreshToken)
            .formParam("scope", "https://vault.azure.net/.default offline_access")
            .when().post(TOKEN)
            .then().statusCode(200).extract().response();

        assertEquals("https://vault.azure.net", audience(refreshed));
    }

    @Test
    void theV1EndpointStillNamesTheResourceParameter() throws Exception {
        Response token = given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "password")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("username", EntraStore.DEV_USER_UPN)
            .formParam("password", "whatever")
            .formParam("resource", "https://management.core.windows.net/")
            .when().post("/" + TENANT + "/oauth2/token")
            .then().statusCode(200).extract().response();

        assertEquals("https://management.core.windows.net/", audience(token));
    }

    @Test
    void theV1EndpointNamesTheResourceParameterWhateverTheScope() throws Exception {
        // Learn's v1.0 code flow page: "scope: ignored" at v1.0; the token is for "resource".
        Response token = given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "password")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("username", EntraStore.DEV_USER_UPN)
            .formParam("password", "whatever")
            .formParam("resource", "https://management.core.windows.net/")
            .formParam("scope", "openid")
            .when().post("/" + TENANT + "/oauth2/token")
            .then().statusCode(200).extract().response();

        assertEquals("https://management.core.windows.net/", audience(token));
        given().auth().oauth2(token.jsonPath().getString("access_token")).when().get(ARM_API)
            .then().statusCode(200);
    }

    @Test
    void aCodeRedeemedAtTheV1EndpointIsForTheTokenRequestsResource() throws Exception {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256")
            .digest(VERIFIER.getBytes(StandardCharsets.US_ASCII)));
        String location = given().redirects().follow(false)
            .queryParam("client_id", EntraStore.DEV_CLIENT_ID).queryParam("redirect_uri", REDIRECT)
            .queryParam("response_type", "code").queryParam("scope", "openid profile")
            .queryParam("code_challenge", challenge).queryParam("code_challenge_method", "S256")
            .get("/" + TENANT + "/oauth2/v2.0/authorize").then().statusCode(302).extract().header("Location");
        String code = URI.create(location).getQuery().substring("code=".length());

        Response token = given().contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "authorization_code")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("redirect_uri", REDIRECT)
            .formParam("code", code)
            .formParam("code_verifier", VERIFIER)
            .formParam("resource", "https://management.azure.com/")
            .when().post("/" + TENANT + "/oauth2/token")
            .then().statusCode(200).extract().response();

        assertEquals("https://management.azure.com/", audience(token));
    }
}
