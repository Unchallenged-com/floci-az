package io.floci.az.services.entra;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import jakarta.inject.Inject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

/** Graph's user writes and revokeSignInSessions, as the token endpoint sees them under validate-user-credentials. */
@QuarkusTest
@TestProfile(PasswordGrantIntegrationTest.Enforced.class)
class UserSessionRevocationTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String TOKEN = "/" + TENANT + "/oauth2/v2.0/token";
    private static final String PASSWORD = "Initial-Passw0rd";
    private static final String SCOPE = "openid offline_access api://resource/read";

    @Inject
    GraphDirectoryStore directory;

    private final String userPrincipalName = "revoked-" + UUID.randomUUID().toString().substring(0, 8) + "@contoso.test";
    private String id;

    @BeforeEach
    void createTheUserThroughGraph() {
        id = given().contentType("application/json").body(Map.of(
                        "accountEnabled", true, "displayName", "Revoked user", "mailNickname", "revoked",
                        "userPrincipalName", userPrincipalName,
                        "passwordProfile", Map.of("password", PASSWORD, "forceChangePasswordNextSignIn", false)))
                .when().post("/v1.0/users").then().statusCode(201).extract().path("id");
    }

    @AfterEach
    void removeIt() {
        directory.delete(TENANT, DirectoryEntitySet.USERS, id);
    }

    private static RequestSpecification client() {
        return given().contentType("application/x-www-form-urlencoded")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID);
    }

    private Response password(String password) {
        return client().formParam("grant_type", "password").formParam("username", userPrincipalName)
                .formParam("password", password).formParam("scope", SCOPE).post(TOKEN);
    }

    private String refreshToken() {
        return password(PASSWORD).then().statusCode(200).extract().path("refresh_token");
    }

    private static Response refresh(String token) {
        return client().formParam("grant_type", "refresh_token").formParam("refresh_token", token).post(TOKEN);
    }

    private void revoke() {
        given().when().post("/v1.0/users/" + id + "/revokeSignInSessions").then().statusCode(200);
    }

    private void patch(Map<String, Object> body) {
        given().contentType("application/json").body(body).when().patch("/v1.0/users/" + id).then().statusCode(204);
    }

    @Test
    void aRefreshTokenIssuedBeforeRevocationIsRefusedAndANewSignInWorks() {
        String before = refreshToken();
        refresh(before).then().statusCode(200);
        revoke();
        refresh(before).then().statusCode(400)
                .body("error", is("invalid_grant"))
                .body("error_codes", contains(50173))
                .body("error_description", startsWith("AADSTS50173: The provided grant has expired due to it being "
                        + "revoked, a fresh auth token is needed."))
                .body("error_description", containsString("TokensValidFrom"));
        String after = refreshToken();
        refresh(after).then().statusCode(200).body("refresh_token", notNullValue());
    }

    @Test
    void aRefreshTokenRenewedBeforeRevocationKeepsTheOriginalSignInTime() {
        String renewed = refresh(refreshToken()).then().statusCode(200).extract().path("refresh_token");
        revoke();
        refresh(renewed).then().statusCode(400).body("error_codes", contains(50173));
    }

    @Test
    void disablingTheUserThroughGraphRefusesSignInAndRefreshUntilReEnabled() {
        String token = refreshToken();
        patch(Map.of("accountEnabled", false));
        password(PASSWORD).then().statusCode(400).body("error_codes", contains(50057));
        refresh(token).then().statusCode(400).body("error", is("invalid_grant"));
        patch(Map.of("accountEnabled", true));
        password(PASSWORD).then().statusCode(200);
        refresh(token).then().statusCode(200);
    }

    @Test
    void aPasswordResetThroughGraphReplacesThePassword() {
        patch(Map.of("passwordProfile", Map.of("password", "Replaced-Passw0rd")));
        password(PASSWORD).then().statusCode(400).body("error_codes", contains(50126));
        password("Replaced-Passw0rd").then().statusCode(200);
    }

    @Test
    void forcingAPasswordChangeThroughGraphRefusesThePasswordGrant() {
        patch(Map.of("passwordProfile", Map.of("forceChangePasswordNextSignIn", true)));
        password(PASSWORD).then().statusCode(400).body("error_codes", contains(50055));
    }
}
