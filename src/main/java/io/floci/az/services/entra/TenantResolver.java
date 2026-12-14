package io.floci.az.services.entra;

/**
 * Resolves which tenant a request acts in, and whose directory serves it. The one implementation today,
 * {@link ConfiguredTenantResolver}, knows the default tenant and the configured ones; another can replace it
 * without touching its callers. Entra's endpoints and Graph resolve through it alike, so a token's {@code oid}
 * and a Graph lookup always read the same directory.
 */
public interface TenantResolver {

    /**
     * @param segment the tenant path segment as sent: a tenant id, or {@code common},
     *                {@code organizations} or {@code consumers}; null when the request has none
     * @param hint    a tenant id the caller already acts in (for example a token's {@code tid}),
     *                consulted only when {@code segment} is null or blank; may be null
     */
    TenantRef resolve(String segment, String hint);

    /** The tenant requests act in when nothing names one. */
    TenantRef defaultTenant();
}
