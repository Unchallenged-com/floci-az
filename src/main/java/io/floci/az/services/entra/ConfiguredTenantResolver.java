package io.floci.az.services.entra;

import io.floci.az.core.directory.AzureDirectory;
import io.floci.az.core.directory.Tenant;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Reserve;
import jakarta.inject.Inject;

import java.util.Optional;
import java.util.Set;

/**
 * Resolves tenants against the tenants the emulator holds ({@link AzureDirectory}): the default tenant
 * ({@code entra.default-tenant-id}) and those configured under {@code floci-az.tenants}. Each is known and
 * served from its own directory, under the id the directory holds whatever the segment's case. The aliases
 * {@code common}, {@code organizations} and {@code consumers} resolve to the default tenant. Any other segment
 * is passed through as the tenant id, unknown, with lookups served from the default tenant's directory, so
 * tokens for an arbitrary tenant id work as they always have; {@code parity-overrides.strict-tenants} has the
 * token endpoint refuse them instead.
 */
@Reserve
@ApplicationScoped
@Priority(0)
public class ConfiguredTenantResolver implements TenantResolver {

    private static final Set<String> ALIASES = Set.of("common", "organizations", "consumers");

    private final AzureDirectory directory;

    @Inject
    public ConfiguredTenantResolver(AzureDirectory directory) {
        this.directory = directory;
    }

    @Override
    public TenantRef resolve(String segment, String hint) {
        if (segment == null || segment.isBlank()) {
            return hint == null || hint.isBlank() ? defaultTenant() : resolve(hint, null);
        }
        if (ALIASES.contains(segment)) {
            return defaultTenant();
        }
        Optional<Tenant> held = directory.tenant(segment);
        if (held.isPresent()) {
            return new TenantRef(held.get().id(), held.get().id(), true);
        }
        return new TenantRef(segment, directory.defaultTenantId(), false);
    }

    @Override
    public TenantRef defaultTenant() {
        String defaultTenantId = directory.defaultTenantId();
        return new TenantRef(defaultTenantId, defaultTenantId, true);
    }
}
