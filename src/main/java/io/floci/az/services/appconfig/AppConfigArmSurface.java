package io.floci.az.services.appconfig;

import io.floci.az.core.arm.ArmLane;
import io.floci.az.core.arm.ArmResourceType;
import io.floci.az.core.arm.ArmSurface;
import io.floci.az.core.arm.ArmSurfaceProvider;
import io.floci.az.core.arm.GlobalName;
import io.floci.az.core.arm.LocationPolicy;
import io.floci.az.core.arm.NameRule;
import io.floci.az.core.cloud.CloudSuffix;
import jakarta.enterprise.context.ApplicationScoped;

import java.util.List;
import java.util.regex.Pattern;

/** The ARM resource types {@link AppConfigHandler} serves through {@link AppConfigArmService}. */
@ApplicationScoped
public class AppConfigArmSurface implements ArmSurfaceProvider {

    public static final String NAMESPACE = "Microsoft.AppConfiguration";

    static final String STORES = "configurationStores";

    /** 5 to 50 letters, digits, underscores and hyphens: the {@code configStoreName} parameter (2024-06-01). */
    static final NameRule STORE_NAME = new NameRule(5, 50, Pattern.compile("[a-zA-Z0-9_-]{5,50}"),
        "InvalidResourceName",
        "The resource name '%s' is invalid: a configuration store name is 5 to 50 letters, digits, underscores and "
            + "hyphens.");

    /** How Azure says a store name is taken: the spec's {@code CheckNameNotAvailable} example. */
    static final String NAME_TAKEN = "The specified name is already in use.";

    /**
     * A store name is a global DNS label under {@code azconfig.io} (Learn's naming rules: scope "global"). No public
     * source gives Azure's create-conflict code, so ARM's generic {@code Conflict} stands in, with the message
     * Azure gives for a taken name in {@code checkNameAvailability}.
     */
    static final GlobalName STORE_DNS_NAME = new GlobalName(CloudSuffix.APPCONFIG, 409, "Conflict", NAME_TAKEN);

    private static final List<ArmSurface> SURFACES = List.of(
        new ArmSurface(NAMESPACE, ArmLane.FILTER, List.of(
            ArmResourceType.resourceGroup(NAMESPACE, STORES, LocationPolicy.REQUIRED)
                .withName(STORE_NAME)
                .withGlobalName(STORE_DNS_NAME))));

    @Override
    public List<ArmSurface> armSurfaces() {
        return SURFACES;
    }
}
