package io.floci.az.testing;

import io.quarkus.test.junit.QuarkusTestProfile;

import java.util.Map;

/**
 * Turns on {@code floci-az.parity-overrides.strict-tokens}, with a second tenant
 * ({@code 77777777-0000-0000-0000-000000000000}) and a subscription of its own, so a test can sign in to either.
 *
 * <p>Shared by the ARM, Key Vault and Graph strict-token test classes: Quarkus builds one application per distinct
 * profile class (see {@link StrictNamesProfile}).
 */
public class StrictTokensProfile implements QuarkusTestProfile {

    public static final String OTHER_TENANT = "77777777-0000-0000-0000-000000000000";
    public static final String OTHER_SUBSCRIPTION = "77777777-1111-0000-0000-000000000000";

    @Override
    public Map<String, String> getConfigOverrides() {
        return Map.of("floci-az.parity-overrides.strict-tokens", "true",
            "floci-az.tenants[0].id", OTHER_TENANT,
            "floci-az.tenants[0].display-name", "Other tenant",
            "floci-az.tenants[0].default-domain", "other.example",
            "floci-az.subscriptions[0].id", OTHER_SUBSCRIPTION,
            "floci-az.subscriptions[0].tenant-id", OTHER_TENANT);
    }
}
