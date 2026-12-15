package io.floci.az.services.entra;

import io.floci.az.testing.ClientCredentialValidationProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

/** A service principal disabled through Graph, as the token endpoint sees it under validate-client-credentials. */
@QuarkusTest
@TestProfile(ClientCredentialValidationProfile.class)
class DisabledServicePrincipalTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String TOKEN = "/" + TENANT + "/oauth2/v2.0/token";

    @Inject
    GraphDirectoryStore directory;

    private String appObjectId;
    private String appId;
    private String secret;

    @BeforeEach
    void registerAnAppWithASecret() {
        Response app = given().contentType("application/json").body(Map.of("displayName", "disabled-connector"))
                .when().post("/v1.0/applications").then().statusCode(201).extract().response();
        appObjectId = app.path("id");
        appId = app.path("appId");
        secret = given().contentType("application/json").body(Map.of())
                .when().post("/v1.0/applications/" + appObjectId + "/addPassword").then().statusCode(200)
                .extract().path("secretText");
    }

    @AfterEach
    void removeIt() {
        given().when().delete("/v1.0/applications/" + appObjectId).then().statusCode(204);
    }

    private Response clientCredentials() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials").formParam("client_id", appId)
                .formParam("client_secret", secret).formParam("scope", "https://management.azure.com/.default")
                .post(TOKEN);
    }

    private void accountEnabled(boolean enabled) {
        given().contentType("application/json").body(Map.of("accountEnabled", enabled))
                .when().patch("/v1.0/servicePrincipals(appId='" + appId + "')").then().statusCode(204);
    }

    @Test
    void aDisabledServicePrincipalGetsNoTokenUntilReEnabled() {
        clientCredentials().then().statusCode(200);
        accountEnabled(false);
        clientCredentials().then().statusCode(400)
                .body("error", is("unauthorized_client"))
                .body("error_codes", contains(7000112))
                .body("error_description", startsWith("AADSTS7000112: Application '" + appId
                        + "'(disabled-connector) is disabled."));
        accountEnabled(true);
        clientCredentials().then().statusCode(200);
    }

    @Test
    void aDisabledClientGetsNoUserTokenEither() {
        accountEnabled(false);
        given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "password").formParam("client_id", appId)
                .formParam("username", EntraStore.DEV_USER_UPN).formParam("password", "unused")
                .formParam("scope", "openid").post(TOKEN)
                .then().statusCode(400).body("error_codes", contains(7000112));
    }
}
