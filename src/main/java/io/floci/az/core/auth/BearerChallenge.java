package io.floci.az.core.auth;

import io.floci.az.config.EmulatorConfig;
import jakarta.ws.rs.core.Response;

import java.util.Optional;

/**
 * The bearer challenge a storage data plane answers an anonymous request with, as Authorize with Microsoft Entra ID
 * describes it: 401 {@code NoAuthenticationInformation} with the identity provider and the resource in
 * {@code WWW-Authenticate}. "Azure Storage Blob and Queue services return a bearer challenge for version 2019-12-12 and
 * newer. Azure Storage Table service returns a bearer challenge for version 2020-12-06 and newer."
 */
public final class BearerChallenge {

    private static final String BLOB_QUEUE_VERSION = "2019-12-12";
    private static final String TABLE_VERSION = "2020-12-06";

    private BearerChallenge() {
    }

    /** Whether a request to {@code serviceType} at {@code version} (null: none) is answered with the challenge. */
    public static boolean answers(String serviceType, String version) {
        return version != null
                && version.compareTo("table".equals(serviceType) ? TABLE_VERSION : BLOB_QUEUE_VERSION) >= 0;
    }

    /**
     * The challenge, in the Blob and Queue services' XML or the Table service's OData error. Its
     * {@code authorization_uri} is floci-az's own authorization server for the default tenant, where Azure names
     * {@code https://login.microsoftonline.com/<tenant_id>/oauth2/authorize}.
     */
    public static Response response(String serviceType, EmulatorConfig config) {
        StorageAuthFailure failure = new StorageAuthFailure(Response.Status.UNAUTHORIZED.getStatusCode(),
                "NoAuthenticationInformation", "Server failed to authenticate the request. Please refer to the "
                + "information in the www-authenticate header.", Optional.empty());
        return Response.fromResponse("table".equals(serviceType) ? failure.odata() : failure.xml())
                .header("WWW-Authenticate", "Bearer authorization_uri=" + config.effectiveBaseUrl() + "/"
                        + config.services().entra().defaultTenantId() + "/oauth2/authorize"
                        + " resource_id=https://storage.azure.com")
                .build();
    }
}
