package io.floci.az.services.entra;

import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.junit.QuarkusTestProfile;
import io.quarkus.test.junit.TestProfile;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Map;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.startsWith;

/**
 * Under {@code parity-overrides.strict-tenants}, the token endpoint refuses a tenant the emulator does not hold
 * as Entra refuses one: {@code 400 invalid_request}, {@code AADSTS90002}. The default tenant, its aliases and the
 * configured tenants keep issuing tokens.
 */
@QuarkusTest
@TestProfile(StrictTenantsTest.Strict.class)
class StrictTenantsTest {

    private static final String UNKNOWN_TENANT = TenantDirectoriesTest.UNKNOWN_TENANT;

    public static class Strict implements QuarkusTestProfile {
        @Override
        public Map<String, String> getConfigOverrides() {
            return Map.of(
                    "floci-az.tenants[0].id", TenantDirectoriesTest.OTHER_TENANT,
                    "floci-az.parity-overrides.strict-tenants", "true");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"oauth2/v2.0/token", "oauth2/token"})
    void anUnknownTenantIsRefusedWithAadsts90002(String endpoint) {
        given().contentType("application/x-www-form-urlencoded")
                .formParam("grant_type", "client_credentials")
                .formParam("client_id", EntraStore.DEV_CLIENT_ID)
                .formParam("client_secret", EntraStore.DEV_CLIENT_SECRET)
                .formParam("scope", "https://management.azure.com/.default")
                .when().post("/" + UNKNOWN_TENANT + "/" + endpoint)
                .then().statusCode(400)
                .body("error", is("invalid_request"))
                .body("error_codes", contains(90002))
                .body("error_description", startsWith("AADSTS90002: Tenant '" + UNKNOWN_TENANT + "' not found. "
                        + "Check to make sure you have the correct tenant ID and are signing into the correct cloud. "
                        + "Check with your subscription administrator, this may happen if there are no active "
                        + "subscriptions for the tenant."));
    }

    @ParameterizedTest
    @ValueSource(strings = {TenantDirectoriesTest.DEFAULT_TENANT, TenantDirectoriesTest.OTHER_TENANT,
        "common", "organizations"})
    void aTenantTheEmulatorHoldsStillIssuesTokens(String tenant) {
        TenantDirectoriesTest.clientToken(tenant);
    }
}
