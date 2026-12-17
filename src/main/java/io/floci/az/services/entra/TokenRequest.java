package io.floci.az.services.entra;

import io.floci.az.services.entra.DirectoryReader.ResourceApi;

import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * A token endpoint request after the parts every grant shares have been resolved.
 *
 * @param form            the decoded form body
 * @param tenantId        the tenant the token is issued in
 * @param directoryTenantId the tenant whose directory serves the request's lookups
 * @param baseUrl         the request base URL, no trailing slash
 * @param v2              whether the v2.0 endpoint was called (controls the ID token's version and the audience)
 * @param clientId        the {@code client_id} from the form or HTTP Basic, or null
 * @param appId           the application id the token is issued to
 * @param clientObjectId  the object id of the client's service principal
 * @param issuers         the {@code iss} of v1.0 and v2.0 tokens in the tenant
 * @param scope           {@code scope}, or the v1 {@code resource} when no scope was sent
 * @param lifetimeSeconds the access token lifetime
 * @param clientCredentialPresent whether the form or Basic header supplied a secret or assertion
 * @param graphResource   Microsoft Graph's resource in the tenant's cloud, which a scope naming no resource is for
 * @param apis            the APIs registered in the directory, by a resource that names them
 */
public record TokenRequest(Map<String, String> form, String tenantId, String directoryTenantId, String baseUrl,
                           boolean v2,
                           String clientId, String appId, String clientObjectId, Issuers issuers,
                           String scope, long lifetimeSeconds, boolean clientCredentialPresent,
                           String graphResource, Function<String, Optional<ResourceApi>> apis) {

    /** The {@code iss} of v1.0 tokens and of v2.0 tokens. */
    public record Issuers(String v1, String v2) {
    }

    /** What an access token for one resource carries: its {@code aud}, {@code ver} and {@code iss}. */
    public record AccessToken(String audience, String version, String issuer) {
    }

    /** The ID token's {@code iss}: the endpoint's. */
    public String issuer() {
        return v2 ? issuers.v2() : issuers.v1();
    }

    /** The ID token's {@code ver}: Learn, the endpoint "only impacts the version of id_tokens". */
    public String tokenVersion() {
        return v2 ? "2.0" : "1.0";
    }

    /** The access token of a {@code client_credentials} request: for the resource of its {@code .default} scope. */
    public AccessToken appAccessToken() {
        return accessToken(Scopes.clientCredentialsAudience(scope, baseUrl));
    }

    /** The access token of a delegated request for {@code requestedScope}. */
    public AccessToken delegatedAccessToken(String requestedScope) {
        return accessToken(delegatedResource(requestedScope));
    }

    /**
     * The target API's {@code requestedAccessTokenVersion} sets the version, whatever the endpoint; an API it does
     * not find in the directory (ARM, Key Vault, Graph) gets the unset value's 1.0. A v2.0 token's {@code aud} "is
     * always the client ID of the API"; a v1.0 token's is "the client ID or the resource URI used in the request".
     */
    private AccessToken accessToken(String resource) {
        Optional<ResourceApi> api = apis.apply(resource);
        if (api.isPresent() && api.get().version2Tokens()) {
            return new AccessToken(api.get().appId(), "2.0", issuers.v2());
        }
        return new AccessToken(resource, "1.0", issuers.v1());
    }

    /**
     * The resource a delegated request for {@code requestedScope} is for: the resource it names, or on the v1.0
     * endpoint the request's {@code resource}, which Learn's v1.0 code flow page makes the target there while it
     * ignores {@code scope}.
     */
    private String delegatedResource(String requestedScope) {
        if (v2) {
            return Scopes.resource(requestedScope, graphResource);
        }
        String resource = form.get("resource");
        return resource == null || resource.isBlank() ? Scopes.firstScope(requestedScope, baseUrl) : resource;
    }
}
