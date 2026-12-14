package io.floci.az.services.keyvault;

import io.floci.az.services.entra.EntraStore;
import io.floci.az.testing.StrictTokensProfile;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.startsWith;

@QuarkusTest
@TestProfile(StrictTokensProfile.class)
@DisplayName("Key Vault: parity-overrides.strict-tokens refuses a token the vault would not honour")
class KeyVaultStrictTokensTest {

    private static final String TENANT = "00000000-0000-0000-0000-000000000002";
    private static final String OTHER_TENANT = StrictTokensProfile.OTHER_TENANT;
    private static final String SECRETS = "/strict-tokens-kv-keyvault/secrets?api-version=7.6";
    private static final String HSM_KEYS = "/strict-tokens-hsm-managedhsm/keys?api-version=7.6";

    private static String tokenFor(String tenant, String resource) {
        return given().formParam("grant_type", "client_credentials")
            .formParam("client_id", EntraStore.DEV_CLIENT_ID)
            .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
            .formParam("scope", resource + "/.default")
            .when().post("/" + tenant + "/oauth2/v2.0/token")
            .then().statusCode(200).extract().path("access_token");
    }

    @Test
    void aVaultTokenOfTheVaultsTenantIsServed() {
        given().auth().oauth2(tokenFor(TENANT, "https://vault.azure.net")).when().get(SECRETS)
            .then().statusCode(200);
    }

    @Test
    void aManagedHsmTokenIsServedByAManagedHsm() {
        given().auth().oauth2(tokenFor(TENANT, "https://managedhsm.azure.net")).when().get(HSM_KEYS)
            .then().statusCode(200);
    }

    @Test
    void aTokenTheEmulatorDidNotSignIsUnauthorizedWithTheChallenge() {
        given().header("Authorization", "Bearer fake-token").when().get(SECRETS)
            .then().statusCode(401)
            .body("error.code", equalTo("Unauthorized"))
            .header("WWW-Authenticate", equalTo("Bearer authorization=\"https://login.microsoftonline.com/"
                + TENANT + "\", resource=\"https://vault.azure.net\""));
    }

    @Test
    void aTokenForAnotherResourceIsUnauthorized() {
        given().auth().oauth2(tokenFor(TENANT, "https://management.azure.com")).when().get(SECRETS)
            .then().statusCode(401)
            .body("error.code", equalTo("Unauthorized"))
            .body("error.message", containsString("https://management.azure.com"));
        given().auth().oauth2(tokenFor(TENANT, "https://vault.azure.net")).when().get(HSM_KEYS)
            .then().statusCode(401)
            .body("error.code", equalTo("Unauthorized"))
            .header("WWW-Authenticate", containsString("resource=\"https://managedhsm.azure.net\""));
    }

    @Test
    void anAuthorizationThatIsNotABearerTokenIsAkv10000() {
        given().header("Authorization", "Basic dXNlcjpwYXNz").when().get(SECRETS)
            .then().statusCode(401)
            .body("error.code", equalTo("Unauthorized"))
            .body("error.message", equalTo("AKV10000: Request is missing a Bearer, PoP, or MTLS_POP token."));
    }

    @Test
    void aTokenFromAnotherTenantIsAkv10032() {
        given().auth().oauth2(tokenFor(OTHER_TENANT, "https://vault.azure.net")).when().get(SECRETS)
            .then().statusCode(401)
            .body("error.code", equalTo("Unauthorized"))
            .body("error.message", startsWith("AKV10032: Invalid issuer. Expected one of "))
            .body("error.message", containsString("/" + TENANT + "/"))
            .body("error.message", containsString("found "))
            .body("error.message", containsString("/" + OTHER_TENANT + "/"));
    }

    @Test
    void aRefusedWriteStoresNothing() {
        given().header("Authorization", "Bearer fake-token").contentType("application/json")
            .body("{\"value\": \"leaked\"}")
            .when().put("/strict-tokens-kv-keyvault/secrets/refused?api-version=7.6")
            .then().statusCode(401);
        given().auth().oauth2(tokenFor(TENANT, "https://vault.azure.net"))
            .when().get("/strict-tokens-kv-keyvault/secrets/refused?api-version=7.6")
            .then().statusCode(404);
    }
}
